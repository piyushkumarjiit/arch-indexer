"""Tests for Step 3a DRF closure."""

from __future__ import annotations

from pathlib import Path

from tests.test_drf_closed_routes import SETTINGS
from tests.test_drf_login import _index, _write

BASE = {
    "proj/__init__.py": "",
    "proj/urls.py": (
        "from django.urls import path\n"
        "from app import views\n"
        "urlpatterns = [path('items/', views.ItemView.as_view())]\n"
    ),
}


def _statuses(root: Path, files: dict[str, str]) -> dict[str, str]:
    repo, cache = root / "repo", root / "cache"
    _write(repo, files)
    return {m: st for (_, m), (st, _, _) in _index(repo, cache).items()}


# 1. Stranger test: isinstance(request.user, AnonymousUser), typed params, SAFE_METHODS


def test_stranger_isinstance_anonymous_and_typed_params(tmp_path: Path) -> None:
    files = {
        **BASE,
        "proj/settings.py": SETTINGS,
        "app/__init__.py": "",
        "app/views.py": (
            "from typing import Any\n"
            "from django.contrib.auth.models import AnonymousUser\n"
            "from rest_framework.permissions import BasePermission\n"
            "from rest_framework.request import Request\n"
            "from rest_framework.response import Response\n"
            "from rest_framework.views import APIView\n"
            "\n"
            "class IsSignedIn(BasePermission):\n"
            "    def has_permission(self, request: Request, view: Any) -> bool:\n"
            "        if not request.user or isinstance(request.user, AnonymousUser):\n"
            "            return False\n"
            "        return True\n"
            "\n"
            "class ItemView(APIView):\n"
            "    permission_classes = [IsSignedIn]\n"
            "    def get(self, request: Request) -> Response:\n"
            "        return Response('ok')\n"
        ),
    }
    assert _statuses(tmp_path, files) == {"GET": "protected"}


def test_stranger_shadowed_anonymous_user_or_isinstance_not_determined(tmp_path: Path) -> None:
    for shadow in (
        "AnonymousUser = object\n",
        "def isinstance(a, b): return False\n",
    ):
        sub = tmp_path / ("anon" if "AnonymousUser" in shadow else "isinst")
        files = {
            **BASE,
            "proj/settings.py": SETTINGS,
            "app/__init__.py": "",
            "app/views.py": (
                "from django.contrib.auth.models import AnonymousUser\n"
                + shadow
                + "from rest_framework.permissions import BasePermission\n"
                "from rest_framework.response import Response\n"
                "from rest_framework.views import APIView\n"
                "\n"
                "class IsSignedIn(BasePermission):\n"
                "    def has_permission(self, request, view):\n"
                "        if isinstance(request.user, AnonymousUser):\n"
                "            return False\n"
                "        return True\n"
                "\n"
                "class ItemView(APIView):\n"
                "    permission_classes = [IsSignedIn]\n"
                "    def get(self, request):\n"
                "        return Response('ok')\n"
            ),
        }
        assert _statuses(sub, files) == {"GET": "not_determined"}


def test_safe_methods_protects_writes_and_keeps_reads_not_determined(tmp_path: Path) -> None:
    files = {
        **BASE,
        "proj/settings.py": SETTINGS,
        "app/__init__.py": "",
        "app/views.py": (
            "from rest_framework import permissions\n"
            "from rest_framework.response import Response\n"
            "from rest_framework.views import APIView\n"
            "\n"
            "class AuthOrReadOnly(permissions.BasePermission):\n"
            "    def has_permission(self, request, view):\n"
            "        return (\n"
            "            (request.user and request.user.is_authenticated)\n"
            "            or request.method in permissions.SAFE_METHODS\n"
            "        )\n"
            "\n"
            "class ItemView(APIView):\n"
            "    permission_classes = [AuthOrReadOnly]\n"
            "    def get(self, request): return Response('ok')\n"
            "    def head(self, request): return Response('ok')\n"
            "    def post(self, request): return Response('ok')\n"
            "    def patch(self, request): return Response('ok')\n"
            "    def delete(self, request): return Response('ok')\n"
        ),
    }
    assert _statuses(tmp_path, files) == {
        "GET": "not_determined",
        "HEAD": "not_determined",
        "POST": "protected",
        "PATCH": "protected",
        "DELETE": "protected",
    }


def test_direct_import_safe_methods_protects_writes(tmp_path: Path) -> None:
    files = {
        **BASE,
        "proj/settings.py": SETTINGS,
        "app/__init__.py": "",
        "app/views.py": (
            "from rest_framework.permissions import SAFE_METHODS, BasePermission\n"
            "from rest_framework.response import Response\n"
            "from rest_framework.views import APIView\n"
            "\n"
            "class AuthOrReadOnly(BasePermission):\n"
            "    def has_permission(self, request, view):\n"
            "        return (\n"
            "            (request.user and request.user.is_authenticated)\n"
            "            or request.method in SAFE_METHODS\n"
            "        )\n"
            "\n"
            "class ItemView(APIView):\n"
            "    permission_classes = [AuthOrReadOnly]\n"
            "    def get(self, request): return Response('ok')\n"
            "    def head(self, request): return Response('ok')\n"
            "    def post(self, request): return Response('ok')\n"
            "    def patch(self, request): return Response('ok')\n"
            "    def delete(self, request): return Response('ok')\n"
        ),
    }
    assert _statuses(tmp_path, files) == {
        "GET": "not_determined",
        "HEAD": "not_determined",
        "POST": "protected",
        "PATCH": "protected",
        "DELETE": "protected",
    }


def test_safe_methods_or_guest_token_on_write_stays_not_determined(tmp_path: Path) -> None:
    files = {
        **BASE,
        "proj/settings.py": SETTINGS,
        "app/__init__.py": "",
        "app/views.py": (
            "from rest_framework.permissions import SAFE_METHODS, BasePermission\n"
            "from rest_framework.response import Response\n"
            "from rest_framework.views import APIView\n"
            "\n"
            "class GuestOrAuth(BasePermission):\n"
            "    def has_permission(self, request, view):\n"
            "        return (\n"
            "            request.user.is_authenticated\n"
            "            or request.method in SAFE_METHODS\n"
            "            or bool(request.GET.get('token'))\n"
            "        )\n"
            "\n"
            "class ItemView(APIView):\n"
            "    permission_classes = [GuestOrAuth]\n"
            "    def get(self, request): return Response('ok')\n"
            "    def post(self, request): return Response('ok')\n"
        ),
    }
    assert _statuses(tmp_path, files) == {"GET": "not_determined", "POST": "not_determined"}


# 2. Class body: bare annotation name: SimpleName


def test_bare_class_annotation_accepted_and_call_annotation_rejected(tmp_path: Path) -> None:
    good = tmp_path / "good"
    assert _statuses(
        good,
        {
            **BASE,
            "proj/settings.py": SETTINGS,
            "app/__init__.py": "",
            "app/roles.py": "class WorkspaceRole:\n    ADMIN = 'admin'\n",
            "app/views.py": (
                "from rest_framework.permissions import BasePermission\n"
                "from rest_framework.response import Response\n"
                "from rest_framework.views import APIView\n"
                "from app.roles import WorkspaceRole\n"
                "\n"
                "class BaseRolePerm(BasePermission):\n"
                "    min_role: WorkspaceRole\n"
                "    def has_permission(self, request, view):\n"
                "        return request.user.is_authenticated\n"
                "\n"
                "class IsAdmin(BaseRolePerm):\n"
                "    min_role = WorkspaceRole.ADMIN\n"
                "\n"
                "class ItemView(APIView):\n"
                "    permission_classes = [IsAdmin]\n"
                "    def get(self, request): return Response('ok')\n"
            ),
        },
    ) == {"GET": "protected"}

    bad = tmp_path / "bad"
    assert _statuses(
        bad,
        {
            **BASE,
            "proj/settings.py": SETTINGS,
            "app/__init__.py": "",
            "app/views.py": (
                "from rest_framework.permissions import BasePermission\n"
                "from rest_framework.response import Response\n"
                "from rest_framework.views import APIView\n"
                "def get_role(): return str\n"
                "\n"
                "class BadPerm(BasePermission):\n"
                "    min_role: get_role()\n"
                "    def has_permission(self, request, view):\n"
                "        return request.user.is_authenticated\n"
                "\n"
                "class ItemView(APIView):\n"
                "    permission_classes = [BadPerm]\n"
                "    def get(self, request): return Response('ok')\n"
            ),
        },
    ) == {"GET": "not_determined"}


# 3. Renderers: if DEBUG and module variable


def test_renderers_if_debug_and_var_accepted_conditional_perms_rejected(tmp_path: Path) -> None:
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    good = tmp_path / "good_var"
    assert _statuses(
        good,
        {
            **BASE,
            "proj/settings.py": (
                "DEBUG = False\n"
                "RENDERERS = ['rest_framework.renderers.JSONRenderer']\n"
                "if DEBUG:\n"
                "    RENDERERS += ['rest_framework.renderers.BrowsableAPIRenderer']\n"
                "REST_FRAMEWORK = {\n"
                "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.AllowAny'],\n"
                "    'DEFAULT_RENDERER_CLASSES': RENDERERS,\n"
                "}\n"
            ),
            "app/__init__.py": "",
            "app/views.py": view_py,
        },
    ) == {"GET": "protected"}

    good_ifelse = tmp_path / "good_ifelse"
    assert _statuses(
        good_ifelse,
        {
            **BASE,
            "proj/settings.py": (
                "DEBUG = False\n"
                "if DEBUG:\n"
                "    RENDERERS = ['rest_framework.renderers.JSONRenderer']\n"
                "else:\n"
                "    RENDERERS = ['rest_framework.renderers.JSONRenderer']\n"
                "REST_FRAMEWORK = {\n"
                "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.AllowAny'],\n"
                "    'DEFAULT_RENDERER_CLASSES': RENDERERS,\n"
                "}\n"
            ),
            "app/__init__.py": "",
            "app/views.py": view_py,
        },
    ) == {"GET": "protected"}

    bad_perm = tmp_path / "bad_perm"
    assert _statuses(
        bad_perm,
        {
            **BASE,
            "proj/settings.py": (
                "DEBUG = False\n"
                "REST_FRAMEWORK = {\n"
                "    'DEFAULT_PERMISSION_CLASSES': [\n"
                "        'rest_framework.permissions.IsAuthenticated',\n"
                "    ],\n"
                "}\n"
                "if DEBUG:\n"
                "    REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'] = []\n"
            ),
            "app/__init__.py": "",
            "app/views.py": (
                "from rest_framework.response import Response\n"
                "from rest_framework.views import APIView\n"
                "class ItemView(APIView):\n"
                "    def get(self, request): return Response('ok')\n"
            ),
        },
    ) == {"GET": "not_determined"}


# 4. drf_standardized_errors handler


def test_drf_standardized_errors_handler_rules(tmp_path: Path) -> None:
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    good = tmp_path / "good_std"
    assert _statuses(
        good,
        {
            **BASE,
            "proj/settings.py": (
                "REST_FRAMEWORK = {\n"
                "    'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler',\n"
                "}\n"
                "DRF_STANDARDIZED_ERRORS = {\n"
                "    'EXCEPTION_HANDLER_CLASS': 'app.exc.CustomHandler',\n"
                "}\n"
            ),
            "app/__init__.py": "",
            "app/exc.py": (
                "from drf_standardized_errors.handler import ExceptionHandler\n"
                "from rest_framework.exceptions import ValidationError\n"
                "class DomainErr(Exception): pass\n"
                "class CustomHandler(ExceptionHandler):\n"
                "    def convert_known_exceptions(self, exc):\n"
                "        if isinstance(exc, DomainErr):\n"
                "            e = ValidationError('bad')\n"
                "            e.status_code = 409\n"
                "            exc = e\n"
                "        return super().convert_known_exceptions(exc)\n"
            ),
            "app/views.py": view_py,
        },
    ) == {"GET": "protected"}

    bad_run = tmp_path / "bad_run"
    assert _statuses(
        bad_run,
        {
            **BASE,
            "proj/settings.py": (
                "REST_FRAMEWORK = {\n"
                "    'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler',\n"
                "}\n"
                "DRF_STANDARDIZED_ERRORS = {\n"
                "    'EXCEPTION_HANDLER_CLASS': 'app.exc.CustomHandler',\n"
                "}\n"
            ),
            "app/__init__.py": "",
            "app/exc.py": (
                "from drf_standardized_errors.handler import ExceptionHandler\n"
                "class CustomHandler(ExceptionHandler):\n"
                "    def run(self):\n"
                "        return None\n"
            ),
            "app/views.py": view_py,
        },
    ) == {"GET": "not_determined"}

    bad_fmt = tmp_path / "bad_fmt"
    assert _statuses(
        bad_fmt,
        {
            **BASE,
            "proj/settings.py": (
                "REST_FRAMEWORK = {\n"
                "    'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler',\n"
                "}\n"
                "DRF_STANDARDIZED_ERRORS = {\n"
                "    'EXCEPTION_FORMATTER_CLASS': 'app.exc.CustomFmt',\n"
                "}\n"
            ),
            "app/__init__.py": "",
            "app/views.py": view_py,
        },
    ) == {"GET": "not_determined"}


# 5. Project handler function


def test_project_exception_handler_passthrough_and_200_rejection(tmp_path: Path) -> None:
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    good = tmp_path / "good_handler"
    assert _statuses(
        good,
        {
            **BASE,
            "proj/settings.py": (
                "REST_FRAMEWORK = {'EXCEPTION_HANDLER': 'app.exc.custom_handler'}\n"
            ),
            "app/__init__.py": "",
            "app/exc.py": (
                "from rest_framework.views import exception_handler as drf_handler\n"
                "class CustomErr(Exception): pass\n"
                "def to_api_exception(exc):\n"
                "    if isinstance(exc, CustomErr):\n"
                "        return exc\n"
                "    return exc\n"
                "def custom_handler(exc, context):\n"
                "    exc = to_api_exception(exc)\n"
                "    response = drf_handler(exc, context)\n"
                "    if response is None:\n"
                "        return None\n"
                "    response.data = {'error': True}\n"
                "    return response\n"
            ),
            "app/views.py": view_py,
        },
    ) == {"GET": "protected"}

    bad_200 = tmp_path / "bad_200"
    assert _statuses(
        bad_200,
        {
            **BASE,
            "proj/settings.py": (
                "REST_FRAMEWORK = {'EXCEPTION_HANDLER': 'app.exc.custom_handler'}\n"
            ),
            "app/__init__.py": "",
            "app/exc.py": (
                "from rest_framework.views import exception_handler\n"
                "def custom_handler(exc, context):\n"
                "    response = exception_handler(exc, context)\n"
                "    if response is not None:\n"
                "        response.status_code = 200\n"
                "    return response\n"
            ),
            "app/views.py": view_py,
        },
    ) == {"GET": "not_determined"}


# 6. Direct BaseAuthentication subclasses


def test_direct_base_authentication_helper_and_bad_default(tmp_path: Path) -> None:
    good = tmp_path / "good_auth"
    assert _statuses(
        good,
        {
            **BASE,
            "proj/settings.py": SETTINGS,
            "app/__init__.py": "",
            "app/views.py": (
                "from rest_framework.authentication import BaseAuthentication\n"
                "from rest_framework.permissions import IsAuthenticated\n"
                "from rest_framework.request import Request\n"
                "from rest_framework.response import Response\n"
                "from rest_framework.views import APIView\n"
                "\n"
                "class KeyAuth(BaseAuthentication):\n"
                "    keyword = b'bearer'\n"
                "    def _extract_key(self, request: Request):\n"
                "        return request.META.get('HTTP_X_API_KEY')\n"
                "    def authenticate(self, request: Request):\n"
                "        raw = self._extract_key(request)\n"
                "        if raw is None:\n"
                "            return None\n"
                "        return (None, None)\n"
                "    def authenticate_header(self, request):\n"
                "        return 'Bearer'\n"
                "\n"
                "class ItemView(APIView):\n"
                "    authentication_classes = [KeyAuth]\n"
                "    permission_classes = [IsAuthenticated]\n"
                "    def get(self, request): return Response('ok')\n"
            ),
        },
    ) == {"GET": "protected"}

    bad_default = tmp_path / "bad_default"
    assert _statuses(
        bad_default,
        {
            **BASE,
            "proj/settings.py": SETTINGS,
            "app/__init__.py": "",
            "app/views.py": (
                "from rest_framework.authentication import BaseAuthentication\n"
                "from rest_framework.permissions import IsAuthenticated\n"
                "from rest_framework.response import Response\n"
                "from rest_framework.views import APIView\n"
                "\n"
                "class DefaultTokenAuth(BaseAuthentication):\n"
                "    def _extract_key(self, request):\n"
                "        return request.headers.get('Authorization', 'guest-token')\n"
                "    def authenticate(self, request):\n"
                "        raw = self._extract_key(request)\n"
                "        if not raw:\n"
                "            return None\n"
                "        return ('guest', None)\n"
                "\n"
                "class ItemView(APIView):\n"
                "    authentication_classes = [DefaultTokenAuth]\n"
                "    permission_classes = [IsAuthenticated]\n"
                "    def get(self, request): return Response('ok')\n"
            ),
        },
    ) == {"GET": "not_determined"}


def test_direct_base_auth_helper_rebind_and_is_none_on_empty_rejected(tmp_path: Path) -> None:
    cases = {
        "rebind": (
            "    def _extract_key(self, request):\n"
            "        token = request.headers.get('Authorization')\n"
            "        if not token:\n"
            "            token = 'guest-token'\n"
            "        return token\n"
            "    def authenticate(self, request):\n"
            "        raw = self._extract_key(request)\n"
            "        if not raw:\n"
            "            return None\n"
            "        return ('guest', None)\n"
        ),
        "sub_call": (
            "    def _extract_key(self, request):\n"
            "        token = request.headers.get('Authorization')\n"
            "        return token[side_effect()]\n"
            "    def authenticate(self, request):\n"
            "        raw = self._extract_key(request)\n"
            "        if not raw:\n"
            "            return None\n"
            "        return ('guest', None)\n"
        ),
        "is_none_empty_default": (
            "    def authenticate(self, request):\n"
            "        raw = request.headers.get('Authorization', '')\n"
            "        if raw is None:\n"
            "            return None\n"
            "        return ('guest', None)\n"
        ),
        "is_none_get_auth_header": (
            "    def authenticate(self, request):\n"
            "        raw = get_authorization_header(request)\n"
            "        if raw is None:\n"
            "            return None\n"
            "        return ('guest', None)\n"
        ),
        "is_none_split": (
            "    def authenticate(self, request):\n"
            "        parts = request.headers.get('Authorization', '').split()\n"
            "        if parts is None:\n"
            "            return None\n"
            "        return ('guest', None)\n"
        ),
    }
    for name, body in cases.items():
        assert _statuses(
            tmp_path / name,
            {
                **BASE,
                "proj/settings.py": SETTINGS,
                "app/__init__.py": "",
                "app/views.py": (
                    "from rest_framework.authentication import BaseAuthentication, "
                    "get_authorization_header\n"
                    "from rest_framework.permissions import IsAuthenticated\n"
                    "from rest_framework.response import Response\n"
                    "from rest_framework.views import APIView\n"
                    "def side_effect(): return 0\n"
                    "class BypassAuth(BaseAuthentication):\n" + body + "class ItemView(APIView):\n"
                    "    authentication_classes = [BypassAuth]\n"
                    "    permission_classes = [IsAuthenticated]\n"
                    "    def get(self, request): return Response('ok')\n"
                ),
            },
        ) == {"GET": "not_determined"}


def test_passthrough_handler_and_exc_mapper_bypasses_rejected(tmp_path: Path) -> None:
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    bad_handlers = {
        "kwarg": (
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def normalize(**kw): pass\n"
            "def custom_handler(exc, context):\n"
            "    response = drf_handler(exc, context)\n"
            "    normalize(resp=response)\n"
            "    return response\n"
        ),
        "alias": (
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def make_ok(r): pass\n"
            "def custom_handler(exc, context):\n"
            "    response = drf_handler(exc, context)\n"
            "    r = response\n"
            "    make_ok(r)\n"
            "    return response\n"
        ),
        "ctx_param": (
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def make_ok(c): pass\n"
            "def custom_handler(exc, ctx):\n"
            "    response = drf_handler(exc, ctx)\n"
            "    make_ok(ctx)\n"
            "    return response\n"
        ),
        "else_return_none": (
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def custom_handler(exc, context):\n"
            "    response = drf_handler(exc, context)\n"
            "    if response is None:\n"
            "        pass\n"
            "    else:\n"
            "        return None\n"
            "    return response\n"
        ),
        "mapper_object": (
            "from builtins import object as O\n"
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def to_api(exc):\n"
            "    if isinstance(exc, O):\n"
            "        return None\n"
            "    return exc\n"
            "def custom_handler(exc, context):\n"
            "    exc = to_api(exc)\n"
            "    return drf_handler(exc, context)\n"
        ),
        "mapper_perm_denied": (
            "from django.core.exceptions import PermissionDenied\n"
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def to_api(exc):\n"
            "    if isinstance(exc, PermissionDenied):\n"
            "        return None\n"
            "    return exc\n"
            "def custom_handler(exc, context):\n"
            "    exc = to_api(exc)\n"
            "    return drf_handler(exc, context)\n"
        ),
        "mapper_unresolved": (
            "from unknown_pkg import Something\n"
            "from rest_framework.views import exception_handler as drf_handler\n"
            "def to_api(exc):\n"
            "    if isinstance(exc, Something):\n"
            "        return None\n"
            "    return exc\n"
            "def custom_handler(exc, context):\n"
            "    exc = to_api(exc)\n"
            "    return drf_handler(exc, context)\n"
        ),
        "mapper_drf_subclass": (
            "from rest_framework.exceptions import NotAuthenticated\n"
            "from rest_framework.views import exception_handler as drf_handler\n"
            "class MyAuth(NotAuthenticated): pass\n"
            "def to_api(exc):\n"
            "    if isinstance(exc, MyAuth):\n"
            "        return None\n"
            "    return exc\n"
            "def custom_handler(exc, context):\n"
            "    exc = to_api(exc)\n"
            "    return drf_handler(exc, context)\n"
        ),
    }
    for name, exc_py in bad_handlers.items():
        assert _statuses(
            tmp_path / name,
            {
                **BASE,
                "proj/settings.py": (
                    "REST_FRAMEWORK = {'EXCEPTION_HANDLER': 'app.exc.custom_handler'}\n"
                ),
                "app/__init__.py": "",
                "app/exc.py": exc_py,
                "app/views.py": view_py,
            },
        ) == {"GET": "not_determined"}


def test_std_err_unsafe_subclass_and_and_rhs_rejected(tmp_path: Path) -> None:
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    settings_py = (
        "REST_FRAMEWORK = "
        "{'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler'}\n"
        "DRF_STANDARDIZED_ERRORS = {'EXCEPTION_HANDLER_CLASS': 'app.exc.CustomHandler'}\n"
    )
    bad_exc = {
        "ok_status": (
            "from drf_standardized_errors.handler import ExceptionHandler\n"
            "from rest_framework.exceptions import APIException, NotAuthenticated\n"
            "class OkExc(APIException):\n"
            "    status_code = 200\n"
            "class CustomHandler(ExceptionHandler):\n"
            "    def convert_known_exceptions(self, exc):\n"
            "        if isinstance(exc, NotAuthenticated):\n"
            "            return OkExc()\n"
            "        return super().convert_known_exceptions(exc)\n"
        ),
        "and_rhs": (
            "from drf_standardized_errors.handler import ExceptionHandler\n"
            "class DomainErr(Exception): pass\n"
            "def make_ok(e): pass\n"
            "class CustomHandler(ExceptionHandler):\n"
            "    def convert_known_exceptions(self, exc):\n"
            "        if isinstance(exc, DomainErr) and make_ok(exc):\n"
            "            pass\n"
            "        return super().convert_known_exceptions(exc)\n"
        ),
        "call_in_args": (
            "from drf_standardized_errors.handler import ExceptionHandler\n"
            "from rest_framework.exceptions import NotAuthenticated, ValidationError\n"
            "def downgrade(e): e.status_code = 200; return 'ok'\n"
            "class CustomHandler(ExceptionHandler):\n"
            "    def convert_known_exceptions(self, exc):\n"
            "        if isinstance(exc, NotAuthenticated):\n"
            "            e = ValidationError(downgrade(exc))\n"
            "        return super().convert_known_exceptions(exc)\n"
        ),
        "third_party_mixin": (
            "from drf_standardized_errors.handler import ExceptionHandler\n"
            "from rest_framework.exceptions import APIException, NotAuthenticated\n"
            "from third_party import OkMixin\n"
            "class MixinExc(OkMixin, APIException): pass\n"
            "class CustomHandler(ExceptionHandler):\n"
            "    def convert_known_exceptions(self, exc):\n"
            "        if isinstance(exc, NotAuthenticated):\n"
            "            return MixinExc()\n"
            "        return super().convert_known_exceptions(exc)\n"
        ),
        "base_monkeypatched": (
            "from drf_standardized_errors.handler import ExceptionHandler\n"
            "class BaseHandler(ExceptionHandler): pass\n"
            "BaseHandler.run = lambda self: None\n"
            "class CustomHandler(BaseHandler): pass\n"
        ),
    }
    for name, exc_py in bad_exc.items():
        assert _statuses(
            tmp_path / name,
            {
                **BASE,
                "proj/settings.py": settings_py,
                "app/__init__.py": "",
                "app/exc.py": exc_py,
                "app/views.py": view_py,
            },
        ) == {"GET": "not_determined"}


def test_renderer_var_cycle_does_not_crash(tmp_path: Path) -> None:
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    for name, settings_py in {
        "mutual": ("A = B\nB = A\nREST_FRAMEWORK = {'DEFAULT_RENDERER_CLASSES': A}\n"),
        "self_cond": (
            "DEBUG = False\n"
            "RENDERERS = ['rest_framework.renderers.JSONRenderer']\n"
            "if DEBUG:\n"
            "    RENDERERS = RENDERERS\n"
            "REST_FRAMEWORK = {'DEFAULT_RENDERER_CLASSES': RENDERERS}\n"
        ),
    }.items():
        assert _statuses(
            tmp_path / name,
            {
                **BASE,
                "proj/settings.py": settings_py,
                "app/__init__.py": "",
                "app/views.py": view_py,
            },
        ) == {"GET": "not_determined"}


def test_outside_patched_exc_class_and_shadowed_builtin_base_rejected(tmp_path: Path) -> None:
    # Oracle: DRF answers a refusal with the raised exception's ``status_code``; a class whose
    # attributes another statement rewrites, or whose ``Exception`` base is really a refusal
    # class, can turn the 401 into a 200 or swallow it, so the route cannot be called protected.
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    std_err = (
        "REST_FRAMEWORK = "
        "{'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler'}\n"
        "DRF_STANDARDIZED_ERRORS = {'EXCEPTION_HANDLER_CLASS': 'app.exc.CustomHandler'}\n"
    )
    own_handler = "REST_FRAMEWORK = {'EXCEPTION_HANDLER': 'app.exc.custom_handler'}\n"
    convert = (
        "from drf_standardized_errors.handler import ExceptionHandler\n"
        "from rest_framework.exceptions import APIException, NotAuthenticated\n"
        "class MyExc(APIException):\n"
        "    status_code = 403\n"
        "{patch}"
        "class CustomHandler(ExceptionHandler):\n"
        "    def convert_known_exceptions(self, exc):\n"
        "        if isinstance(exc, NotAuthenticated):\n"
        "            return MyExc()\n"
        "        return super().convert_known_exceptions(exc)\n"
    )
    mapper = (
        "from rest_framework.exceptions import NotAuthenticated\n"
        "from rest_framework.views import exception_handler as drf_handler\n"
        "{patch}"
        "class DomainErr(Exception): pass\n"
        "def to_api(exc):\n"
        "    if isinstance(exc, DomainErr):\n"
        "        return None\n"
        "    return exc\n"
        "def custom_handler(exc, context):\n"
        "    exc = to_api(exc)\n"
        "    return drf_handler(exc, context)\n"
    )
    cases = {
        "convert_clean": (std_err, convert.format(patch=""), "protected"),
        "convert_patched": (
            std_err,
            convert.format(patch="MyExc.status_code = 200\n"),
            "not_determined",
        ),
        "mapper_clean": (own_handler, mapper.format(patch=""), "protected"),
        "mapper_shadowed": (
            own_handler,
            mapper.format(patch="Exception = NotAuthenticated\n"),
            "not_determined",
        ),
        "mapper_library_base": (
            own_handler,
            mapper.format(patch="from unknown_pkg import Base as Exception\n"),
            "not_determined",
        ),
    }
    for name, (settings_py, exc_py, want) in cases.items():
        assert _statuses(
            tmp_path / name,
            {
                **BASE,
                "proj/settings.py": settings_py,
                "app/__init__.py": "",
                "app/exc.py": exc_py,
                "app/views.py": view_py,
            },
        ) == {"GET": want}, name


def test_drf_exc_subclass_string_attrs_accepted(tmp_path: Path) -> None:
    # Oracle: DRF's documented APIException subclass pattern sets plain string class
    # attributes ``default_detail`` and ``default_code``; these do not alter refusal
    # status codes, whereas an interpolated f-string can invoke arbitrary code.
    view_py = (
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\n"
        "from rest_framework.views import APIView\n"
        "class ItemView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response('ok')\n"
    )
    settings_py = (
        "REST_FRAMEWORK = "
        "{'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler'}\n"
        "DRF_STANDARDIZED_ERRORS = {'EXCEPTION_HANDLER_CLASS': 'app.exc.CustomHandler'}\n"
    )
    exc_template = (
        "from drf_standardized_errors.handler import ExceptionHandler\n"
        "from rest_framework.exceptions import APIException, NotAuthenticated\n"
        "def helper(): return 'x'\n"
        "class MyExc(APIException):\n"
        "    status_code = 403\n"
        "{attrs}"
        "class CustomHandler(ExceptionHandler):\n"
        "    def convert_known_exceptions(self, exc):\n"
        "        if isinstance(exc, NotAuthenticated):\n"
        "            return MyExc()\n"
        "        return super().convert_known_exceptions(exc)\n"
    )
    cases = {
        "plain_strings": (
            '    default_detail = "Authentication required."\n    default_code = "auth_required"\n',
            "protected",
        ),
        "interpolated_fstring": (
            '    default_detail = f"Denied: {helper()}"\n',
            "not_determined",
        ),
    }
    for name, (attrs, want) in cases.items():
        assert _statuses(
            tmp_path / name,
            {
                **BASE,
                "proj/settings.py": settings_py,
                "app/__init__.py": "",
                "app/exc.py": exc_template.format(attrs=attrs),
                "app/views.py": view_py,
            },
        ) == {"GET": want}, name
