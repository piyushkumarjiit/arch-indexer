"""Step 3a core DRF tests: Items 1, 2, 3, 4, and 6 (accept + attack cases)."""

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


# -- Item 1: AnonymousUser, typed params, SAFE_METHODS --------------------------------------------


def test_item1_anonymous_user_and_typed_params_accepted(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from django.contrib.auth.models import AnonymousUser
from rest_framework.permissions import BasePermission
from rest_framework.request import Request
from rest_framework.views import APIView
from rest_framework.response import Response

class IsSignedIn(BasePermission):
    def has_permission(self, request: Request, view: APIView) -> bool:
        if isinstance(request.user, AnonymousUser):
            return False
        return True

class ItemView(APIView):
    permission_classes = [IsSignedIn]
    def get(self, request):
        return Response({})
"""
    got = _statuses(_make_app(tmp_path, settings, views))
    assert got[("/api/items/", "GET")] == "protected"


def test_item1_safe_methods_read_uncertain_write_protected(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from rest_framework.permissions import BasePermission, SAFE_METHODS
from rest_framework.views import APIView
from rest_framework.response import Response

class ReadOnlyOrAuth(BasePermission):
    def has_permission(self, request, view):
        if not request.user.is_authenticated and request.method not in SAFE_METHODS:
            return False
        return True

class ItemView(APIView):
    permission_classes = [ReadOnlyOrAuth]
    def get(self, request):
        return Response({})
    def post(self, request):
        return Response({})
"""
    got = _statuses(_make_app(tmp_path, settings, views))
    assert got[("/api/items/", "GET")] == "not_determined"
    assert got[("/api/items/", "POST")] == "protected"


# -- Item 2: Bare class annotations ---------------------------------------------------------------


def test_item2_bare_class_annotation_accepted_and_calls_rejected(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    good_views = """
from rest_framework.permissions import BasePermission
from rest_framework.views import APIView
from rest_framework.response import Response

class Helper:
    pass

class Perm(BasePermission):
    helper: Helper
    def has_permission(self, request, view):
        return request.user.is_authenticated

class ItemView(APIView):
    permission_classes = [Perm]
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(_make_app(tmp_path / "good", settings, good_views))[("/api/items/", "GET")]
        == "protected"
    )

    for bad_ann in (
        "helper: evil()",
        "helper: list[int]",
        "helper: Helper = 1",
        "helper: UnknownCls",
    ):
        bad_views = good_views.replace("helper: Helper", bad_ann)
        got = _statuses(_make_app(tmp_path / f"bad_{abs(hash(bad_ann))}", settings, bad_views))
        assert got[("/api/items/", "GET")] == "not_determined"


# -- Item 3: DEFAULT_RENDERER_CLASSES -------------------------------------------------------------


def test_item3_renderer_classes_if_debug_and_if_else_accepted(tmp_path: Path) -> None:
    settings_debug = """
DEBUG = True
DEFAULT_RENDERER_CLASSES = ['rest_framework.renderers.JSONRenderer']
if DEBUG:
    DEFAULT_RENDERER_CLASSES += ['rest_framework.renderers.BrowsableAPIRenderer']
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
    'DEFAULT_RENDERER_CLASSES': DEFAULT_RENDERER_CLASSES,
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response
class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(_make_app(tmp_path / "dbg", settings_debug, views))[("/api/items/", "GET")]
        == "protected"
    )

    settings_ifelse = """
DEBUG = False
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
}
if DEBUG:
    REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES'] = [
        'rest_framework.renderers.JSONRenderer',
        'rest_framework.renderers.BrowsableAPIRenderer',
    ]
else:
    REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES'] = ['rest_framework.renderers.JSONRenderer']
"""
    assert (
        _statuses(_make_app(tmp_path / "ifelse", settings_ifelse, views))[("/api/items/", "GET")]
        == "protected"
    )


def test_item3_renderer_cycle_and_second_settings_empty_perms_rejected(tmp_path: Path) -> None:
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response
class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    cycle_settings = """
A = B
B = A
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
    'DEFAULT_RENDERER_CLASSES': A,
}
"""
    assert (
        _statuses(_make_app(tmp_path / "cycle", cycle_settings, views))[("/api/items/", "GET")]
        == "not_determined"
    )

    settings1 = """
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
}
"""
    settings2 = """
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': [],
}
"""
    root = _make_app(tmp_path / "two", settings1, views, {"proj/settings_dev.py": settings2})
    assert _statuses(root)[("/api/items/", "GET")] == "not_determined"


# -- Item 4: drf_standardized_errors --------------------------------------------------------------


def test_item4_standardized_errors_accepted_and_attacks_rejected(tmp_path: Path) -> None:
    base_views = """
from rest_framework.views import APIView
from rest_framework.response import Response
class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    good_handler = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework.exceptions import NotAuthenticated, Throttled

class CustomHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc):
        if isinstance(exc, Throttled):
            extra = ("wait")
            return super().convert_known_exceptions(exc)
        if isinstance(exc, NotAuthenticated) and exc.detail == exc.default_detail:
            return NotAuthenticated("login required")
        return super().convert_known_exceptions(exc)
"""
    settings = """
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
    'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler',
}
DRF_STANDARDIZED_ERRORS = {
    'EXCEPTION_HANDLER_CLASS': 'proj.handlers.CustomHandler',
}
"""
    root = _make_app(tmp_path / "good", settings, base_views, {"proj/handlers.py": good_handler})
    assert _statuses(root)[("/api/items/", "GET")] == "protected"

    # Absent EXCEPTION_HANDLER_CLASS
    settings_no_cls = """
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
    'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler',
}
"""
    assert (
        _statuses(_make_app(tmp_path / "nocls", settings_no_cls, base_views))[
            ("/api/items/", "GET")
        ]
        == "protected"
    )

    # Attack 1: and evil(exc)
    bad_call = good_handler.replace("exc.detail == exc.default_detail", "evil(exc)")
    assert (
        _statuses(
            _make_app(tmp_path / "bad_call", settings, base_views, {"proj/handlers.py": bad_call})
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # Attack 2: ErrorDetail
    bad_ed = good_handler.replace(
        "from rest_framework.exceptions import NotAuthenticated, Throttled",
        "from rest_framework.exceptions import ErrorDetail, NotAuthenticated, Throttled",
    ).replace('return NotAuthenticated("login required")', 'return ErrorDetail("bad")')
    assert (
        _statuses(
            _make_app(tmp_path / "bad_ed", settings, base_views, {"proj/handlers.py": bad_ed})
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # Attack 3: status_code = 200
    bad_200 = good_handler.replace(
        'return NotAuthenticated("login required")',
        "exc.status_code = 200",
    )
    assert (
        _statuses(
            _make_app(tmp_path / "bad_200", settings, base_views, {"proj/handlers.py": bad_200})
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # Attack 4: EXCEPTION_FORMATTER_CLASS
    bad_fmt = settings.replace(
        "'EXCEPTION_HANDLER_CLASS': 'proj.handlers.CustomHandler',",
        "'EXCEPTION_HANDLER_CLASS': 'proj.handlers.CustomHandler',\n"
        "    'EXCEPTION_FORMATTER_CLASS': 'proj.fmt.Fmt',",
    )
    assert (
        _statuses(
            _make_app(tmp_path / "bad_fmt", bad_fmt, base_views, {"proj/handlers.py": good_handler})
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # Attack 5: outside-patched handler
    patched_extra = {
        "proj/handlers.py": good_handler,
        "proj/patch.py": (
            "from proj.handlers import CustomHandler\nCustomHandler.run = lambda self: None\n"
        ),
    }
    assert (
        _statuses(_make_app(tmp_path / "bad_patch", settings, base_views, patched_extra))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )


# -- Item 6: Direct BaseAuthentication subclasses -------------------------------------------------


@pytest.mark.parametrize(
    ("auth_code", "expected"),
    [
        (
            """
class Auth(BaseAuthentication):
    def _extract_key(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header.startswith("api-key "):
            return None
        return header
    def authenticate(self, request):
        key = self._extract_key(request)
        if not key:
            return None
        return (object(), key)
""",
            "protected",
        ),
        (
            """
from rest_framework.authentication import get_authorization_header
class Auth(BaseAuthentication):
    def authenticate(self, request):
        raw = get_authorization_header(request).split()
        if not raw:
            return None
        return (object(), raw)
""",
            "protected",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.META.get("HTTP_HOST"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.headers.get("User-Agent"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.headers.get("Accept"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.headers.get("X-CSRFToken"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        x = request.META.get("HTTP_AUTHORIZATION", "")
        if x is None:
            return None
        return (object(), x)
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def _extract_key(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header.startswith(""):
            return None
        return header
    def authenticate(self, request):
        key = self._extract_key(request)
        if key is None:
            return None
        return (object(), key)
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.META.get("HTTP_X_CSRFTOKEN"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.headers.get("X-XSRF-Token"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if not request.META.get("AUTHORIZATION"):
            return None
        return (object(), "ok")
""",
            "not_determined",
        ),
        (
            """
class Auth(BaseAuthentication):
    def authenticate(self, request: evil()):
        return None
""",
            "not_determined",
        ),
    ],
)
def test_item6_base_authentication_cases(tmp_path: Path, auth_code: str, expected: str) -> None:
    settings = """
REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
}
"""
    views = f"""
from rest_framework.authentication import BaseAuthentication
from rest_framework.views import APIView
from rest_framework.response import Response

{auth_code}

class ItemView(APIView):
    authentication_classes = [Auth]
    def get(self, request):
        return Response({{}})
"""
    assert _statuses(_make_app(tmp_path, settings, views))[("/api/items/", "GET")] == expected


def test_review_regressions_if_elif_else_outside_mutation_and_fstring(tmp_path: Path) -> None:
    # 1. ExceptionHandler with if / elif / else returning 200 in trailing else
    settings_eh = """
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [],
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
    'EXCEPTION_HANDLER': 'drf_standardized_errors.handler.exception_handler',
}
DRF_STANDARDIZED_ERRORS = {
    'EXCEPTION_HANDLER_CLASS': 'proj.handlers.CustomHandler',
}
"""
    views_eh = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    bad_eh = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework.exceptions import Throttled, ValidationError

class CustomHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc):
        if isinstance(exc, Throttled):
            pass
        elif isinstance(exc, ValidationError):
            pass
        else:
            exc.status_code = 200
            return exc
        return super().convert_known_exceptions(exc)
"""
    assert (
        _statuses(_make_app(tmp_path / "eh", settings_eh, views_eh, {"proj/handlers.py": bad_eh}))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )

    # 2. BaseAuthentication if / elif / else trailing else
    settings_auth = """
REST_FRAMEWORK = {
    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],
}
"""
    views_elif_else = """
from rest_framework.authentication import BaseAuthentication
from rest_framework.views import APIView
from rest_framework.response import Response

class Auth(BaseAuthentication):
    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if header.startswith("Bearer "):
            return (object(), "bearer")
        elif header.startswith("Token "):
            return (object(), "token")
        else:
            return (object(), "guest")
        return None

class ItemView(APIView):
    authentication_classes = [Auth]
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(_make_app(tmp_path / "elif_else", settings_auth, views_elif_else))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )

    # 3. BaseAuthentication else-fallthrough in 1-level helper
    views_else_fall = """
from rest_framework.authentication import BaseAuthentication
from rest_framework.views import APIView
from rest_framework.response import Response

class Auth(BaseAuthentication):
    def _extract_key(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if header:
            key = header
        else:
            key = "backdoor"
        return key
    def authenticate(self, request):
        key = self._extract_key(request)
        if not key:
            return None
        return (object(), key)

class ItemView(APIView):
    authentication_classes = [Auth]
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(_make_app(tmp_path / "else_fall", settings_auth, views_else_fall))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )

    # 4. BaseAuthentication mutated from outside module
    views_outside = """
from rest_framework.authentication import BaseAuthentication
from rest_framework.views import APIView
from rest_framework.response import Response

class Auth(BaseAuthentication):
    keyword = "Bearer "
    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header.startswith(self.keyword):
            return None
        return (object(), header)

class ItemView(APIView):
    authentication_classes = [Auth]
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(
            _make_app(
                tmp_path / "outside",
                settings_auth,
                views_outside,
                {"proj/patch.py": 'from proj.views import Auth\nAuth.keyword = ""\n'},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # 5. f-string in SAFE_METHODS-like tuple does not crash literal_eval
    settings_perm = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views_fstr = """
from rest_framework.permissions import BasePermission
from rest_framework.views import APIView
from rest_framework.response import Response

class FStrPerm(BasePermission):
    def has_permission(self, request, view):
        if not request.user.is_authenticated and request.method not in (f"GET", "HEAD", "OPTIONS"):
            return False
        return True

class ItemView(APIView):
    permission_classes = [FStrPerm]
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(_make_app(tmp_path / "fstr", settings_perm, views_fstr))[("/api/items/", "GET")]
        == "not_determined"
    )

    # 6. Monkey-patched status.HTTP_401_UNAUTHORIZED in ExceptionHandler._is_4xx
    eh_401 = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework import status
from rest_framework.exceptions import NotAuthenticated

class CustomHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc):
        if isinstance(exc, NotAuthenticated):
            exc.status_code = status.HTTP_401_UNAUTHORIZED
        return super().convert_known_exceptions(exc)
"""
    assert (
        _statuses(
            _make_app(
                tmp_path / "eh_401",
                settings_eh,
                views_eh,
                {
                    "proj/handlers.py": eh_401,
                    "proj/patch.py": (
                        "from rest_framework import status\nstatus.HTTP_401_UNAUTHORIZED = 200\n"
                    ),
                },
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


def test_defect_f_renderer_self_concat_under_debug(tmp_path: Path) -> None:
    settings = """
DEBUG = True
REST_FRAMEWORK_DEFAULT_RENDERER_CLASSES = ("rest_framework.renderers.JSONRenderer",)
if DEBUG:
    REST_FRAMEWORK_DEFAULT_RENDERER_CLASSES = (
        REST_FRAMEWORK_DEFAULT_RENDERER_CLASSES
        + ("rest_framework.renderers.BrowsableAPIRenderer",)
    )
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": REST_FRAMEWORK_DEFAULT_RENDERER_CLASSES,
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    assert _statuses(_make_app(tmp_path, settings, views))[("/api/items/", "GET")] == "protected"


def test_defect_g_status_4xx_with_unrelated_status_attr(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
DRF_STANDARDIZED_ERRORS = {
    "EXCEPTION_HANDLER_CLASS": "proj.views.CustomExceptionHandler",
}
"""
    views = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework import exceptions, status
from rest_framework.views import APIView
from rest_framework.response import Response

class CustomExceptionHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc: Exception) -> Exception:
        if isinstance(exc, exceptions.AuthenticationFailed):
            exc.status_code = status.HTTP_401_UNAUTHORIZED
        return super().convert_known_exceptions(exc)

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    other = """
def cancel(deployment):
    deployment.status = "CANCELLED"
"""
    assert (
        _statuses(_make_app(tmp_path, settings, views, extra={"proj/other.py": other}))[
            ("/api/items/", "GET")
        ]
        == "protected"
    )


def test_defect_h_third_party_renderer_allowed(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": (
        "rest_framework.renderers.JSONRenderer",
        "rest_framework.renderers.BrowsableAPIRenderer",
        "rest_framework_xml.renderers.XMLRenderer",
    ),
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    assert _statuses(_make_app(tmp_path, settings, views))[("/api/items/", "GET")] == "protected"


def test_is_4xx_rejects_module_rebound_status(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
DRF_STANDARDIZED_ERRORS = {
    "EXCEPTION_HANDLER_CLASS": "proj.handlers.CustomExceptionHandler",
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    handlers = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework import exceptions, status

class CustomExceptionHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc: Exception) -> Exception:
        if isinstance(exc, exceptions.AuthenticationFailed):
            exc.status_code = status.HTTP_401_UNAUTHORIZED
        return super().convert_known_exceptions(exc)
"""
    rebind = """
from proj import handlers

class FakeStatus:
    HTTP_401_UNAUTHORIZED = 200

handlers.status = FakeStatus()
"""
    assert (
        _statuses(
            _make_app(
                tmp_path,
                settings,
                views,
                extra={"proj/handlers.py": handlers, "proj/rebind.py": rebind},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


def test_safe_settings_rejects_unresolved_qmark_classes(tmp_path: Path) -> None:
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    # Undefined renderer name in DEFAULT_RENDERER_CLASSES
    settings_undef = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": [UnknownRenderer],
}
"""
    assert (
        _statuses(_make_app(tmp_path / "undef", settings_undef, views))[("/api/items/", "GET")]
        == "not_determined"
    )

    # Wildcard-imported renderer in DEFAULT_RENDERER_CLASSES
    settings_star = """
from some_pkg import *
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": [StarRenderer],
}
"""
    assert (
        _statuses(_make_app(tmp_path / "star", settings_star, views))[("/api/items/", "GET")]
        == "not_determined"
    )

    # self.attrs-shadowed renderer name in DEFAULT_RENDERER_CLASSES
    settings_shadow = """
from rest_framework.renderers import JSONRenderer
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": [JSONRenderer],
}
"""
    shadow_mod = """
class Holder:
    pass
Holder.JSONRenderer = object
"""
    assert (
        _statuses(
            _make_app(
                tmp_path / "shadow",
                settings_shadow,
                views,
                extra={"proj/shadow.py": shadow_mod},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # Unresolved parser in DEFAULT_PARSER_CLASSES (non-renderer helper)
    settings_parser = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_PARSER_CLASSES": [UnknownParser],
}
"""
    assert (
        _statuses(_make_app(tmp_path / "parser", settings_parser, views))[("/api/items/", "GET")]
        == "not_determined"
    )


def test_cke_rejects_call_or_walrus_in_signature(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
DRF_STANDARDIZED_ERRORS = {
    "EXCEPTION_HANDLER_CLASS": "proj.handlers.CustomExceptionHandler",
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    handlers_call = """
from drf_standardized_errors.handler import ExceptionHandler

def evil():
    return None

class CustomExceptionHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc: Exception = evil()):
        return super().convert_known_exceptions(exc)
"""
    assert (
        _statuses(
            _make_app(tmp_path / "call", settings, views, extra={"proj/handlers.py": handlers_call})
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    handlers_walrus = """
from drf_standardized_errors.handler import ExceptionHandler

def evil():
    return Exception

class CustomExceptionHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc: (x := evil())):
        return super().convert_known_exceptions(exc)
"""
    assert (
        _statuses(
            _make_app(
                tmp_path / "walrus", settings, views, extra={"proj/handlers.py": handlers_walrus}
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


def test_base_auth_rejects_staticmethod_authenticate_and_header(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_AUTHENTICATION_CLASSES": ["proj.auth.SubAuth"],
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    # @staticmethod def authenticate
    auth_static_auth = """
from rest_framework.authentication import BaseAuthentication

class BaseAuth(BaseAuthentication):
    def authenticate(self, request):
        if not request.META.get("HTTP_AUTHORIZATION"):
            return None
        return (object(), None)

class SubAuth(BaseAuth):
    @staticmethod
    def authenticate(request):
        return (object(), "backdoor")
"""
    assert (
        _statuses(
            _make_app(
                tmp_path / "static_auth",
                settings,
                views,
                extra={"proj/auth.py": auth_static_auth},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )

    # @staticmethod def authenticate_header
    auth_static_hdr = """
from rest_framework.authentication import BaseAuthentication

class BaseAuth(BaseAuthentication):
    def authenticate(self, request):
        if not request.META.get("HTTP_AUTHORIZATION"):
            return None
        return (object(), None)

class SubAuth(BaseAuth):
    @staticmethod
    def authenticate_header(request):
        return "Bearer"
"""
    assert (
        _statuses(
            _make_app(
                tmp_path / "static_hdr",
                settings,
                views,
                extra={"proj/auth.py": auth_static_hdr},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


def test_base_auth_rejects_attr_method_cross_shadowing(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_AUTHENTICATION_CLASSES": ["proj.auth.SubAuth"],
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    # (a) BaseAuth.flag = False shadowed by SubAuth.def flag(self)
    auth_a = """
from rest_framework.authentication import BaseAuthentication

class BaseAuth(BaseAuthentication):
    flag = False

    def authenticate(self, request):
        if not self.flag:
            return None
        return (object(), "backdoor")

class SubAuth(BaseAuth):
    def flag(self):
        pass
"""
    assert (
        _statuses(_make_app(tmp_path / "case_a", settings, views, extra={"proj/auth.py": auth_a}))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )

    # (b) BaseAuth.def _extract shadowed by SubAuth._extract = None
    auth_b = """
from rest_framework.authentication import BaseAuthentication

class BaseAuth(BaseAuthentication):
    def _extract(self, request):
        return None

    def authenticate(self, request):
        tok = self._extract(request)
        if not tok:
            return None
        return (object(), tok)

class SubAuth(BaseAuth):
    _extract = None
"""
    assert (
        _statuses(_make_app(tmp_path / "case_b", settings, views, extra={"proj/auth.py": auth_b}))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )

    # (c) SubAuth sets authenticate = None
    auth_c = """
from rest_framework.authentication import BaseAuthentication

class BaseAuth(BaseAuthentication):
    def authenticate(self, request):
        if not request.META.get("HTTP_AUTHORIZATION"):
            return None
        return (object(), None)

class SubAuth(BaseAuth):
    authenticate = None
"""
    assert (
        _statuses(_make_app(tmp_path / "case_c", settings, views, extra={"proj/auth.py": auth_c}))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )


def test_is_4xx_allows_unrelated_module_basename_in_sibling(tmp_path: Path) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
DRF_STANDARDIZED_ERRORS = {
    "EXCEPTION_HANDLER_CLASS": "proj.base.CustomExceptionHandler",
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    base_mod = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework import exceptions, status

class CustomExceptionHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc: Exception) -> Exception:
        if isinstance(exc, exceptions.AuthenticationFailed):
            exc.status_code = status.HTTP_401_UNAUTHORIZED
        return super().convert_known_exceptions(exc)
"""
    sibling = """
def inspect_pr(deployment, payload):
    deployment.status = "CANCELLED"
    base = payload.get("base")
    return base
"""
    assert (
        _statuses(
            _make_app(
                tmp_path,
                settings,
                views,
                extra={"proj/base.py": base_mod, "proj/sibling.py": sibling},
            )
        )[("/api/items/", "GET")]
        == "protected"
    )


@pytest.mark.parametrize(
    "rebind",
    [
        (
            "import proj\n"
            "class FakeStatus:\n    HTTP_401_UNAUTHORIZED = 200\n"
            "proj.handlers.status = FakeStatus()\n"
        ),
        (
            "import proj as p\n"
            "class FakeStatus:\n    HTTP_401_UNAUTHORIZED = 200\n"
            "p.handlers.status = FakeStatus()\n"
        ),
        (
            "from proj import handlers\n"
            "class FakeStatus:\n    HTTP_401_UNAUTHORIZED = 200\n"
            "handlers.__dict__['status'] = FakeStatus()\n"
        ),
        (
            "from proj import handlers\n"
            "class FakeStatus:\n    HTTP_401_UNAUTHORIZED = 200\n"
            "vars(handlers)['status'] = FakeStatus()\n"
        ),
    ],
)
def test_is_4xx_rejects_parent_import_and_dict_rebound_status(tmp_path: Path, rebind: str) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
DRF_STANDARDIZED_ERRORS = {
    "EXCEPTION_HANDLER_CLASS": "proj.handlers.CustomExceptionHandler",
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    handlers = """
from drf_standardized_errors.handler import ExceptionHandler
from rest_framework import exceptions, status

class CustomExceptionHandler(ExceptionHandler):
    def convert_known_exceptions(self, exc: Exception) -> Exception:
        if isinstance(exc, exceptions.AuthenticationFailed):
            exc.status_code = status.HTTP_401_UNAUTHORIZED
        return super().convert_known_exceptions(exc)
"""
    assert (
        _statuses(
            _make_app(
                tmp_path,
                settings,
                views,
                extra={"proj/handlers.py": handlers, "proj/rebind.py": rebind},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


@pytest.mark.parametrize(
    "rebind",
    [
        "from proj.handlers import CustomExceptionHandler as H\nH.run = lambda self: None\n",
        (
            "from proj.handlers import CustomExceptionHandler as H\n"
            "setattr(H, 'run', lambda self: None)\n"
        ),
        (
            "from proj.handlers import CustomExceptionHandler as H\n"
            "H.__dict__['run'] = lambda self: None\n"
        ),
        (
            "from proj.handlers import CustomExceptionHandler as H\n"
            "vars(H)['run'] = lambda self: None\n"
        ),
    ],
)
def test_safe_standardized_errors_rejects_aliased_class_mutation(
    tmp_path: Path, rebind: str
) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
DRF_STANDARDIZED_ERRORS = {
    "EXCEPTION_HANDLER_CLASS": "proj.handlers.CustomExceptionHandler",
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    handlers = """
from drf_standardized_errors.handler import ExceptionHandler

class CustomExceptionHandler(ExceptionHandler):
    pass
"""
    assert (
        _statuses(
            _make_app(
                tmp_path,
                settings,
                views,
                extra={"proj/handlers.py": handlers, "proj/rebind.py": rebind},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


@pytest.mark.parametrize(
    "rebind",
    [
        "from proj.views import Auth as A\nA.keyword = ''\n",
        "from proj.views import Auth as A\nsetattr(A, 'keyword', '')\n",
        "from proj.views import Auth as A\nA.__dict__['keyword'] = ''\n",
        "from proj.views import Auth as A\nvars(A)['keyword'] = ''\n",
    ],
)
def test_stays_anonymous_rejects_aliased_auth_mutation(tmp_path: Path, rebind: str) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
"""
    views = """
from rest_framework.authentication import TokenAuthentication
from rest_framework.views import APIView
from rest_framework.response import Response

class Auth(TokenAuthentication):
    pass

class ItemView(APIView):
    authentication_classes = [Auth]
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(_make_app(tmp_path, settings, views, extra={"proj/rebind.py": rebind}))[
            ("/api/items/", "GET")
        ]
        == "not_determined"
    )


@pytest.mark.parametrize(
    "signature",
    [
        "def is_allowed(request: evil()):",
        "def is_allowed(request=evil()):",
        "def is_allowed(request) -> evil():",
        "def is_allowed(request=(x := 1)):",
    ],
)
def test_refuses_helper_rejects_header_call_and_walrus(tmp_path: Path, signature: str) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["proj.views.Perm"],
}
"""
    views = f"""
from rest_framework.permissions import BasePermission
from rest_framework.views import APIView
from rest_framework.response import Response

def evil():
    return object

{signature}
    return request.user.is_authenticated

class Perm(BasePermission):
    def has_permission(self, request, view):
        return is_allowed(request)

class ItemView(APIView):
    def get(self, request):
        return Response({{}})
"""
    assert (
        _statuses(_make_app(tmp_path, settings, views))[("/api/items/", "GET")] == "not_determined"
    )


@pytest.mark.parametrize(
    "prod_settings",
    [
        (
            "from proj.settings import *\n"
            'DRF_STANDARDIZED_ERRORS = {"EXCEPTION_FORMATTER_CLASS": "proj.fmt.CustomFormatter"}\n'
        ),
        (
            "from proj.settings import *\n"
            'DRF_STANDARDIZED_ERRORS = {"EXCEPTION_HANDLER_CLASS": "proj.handlers.BadHandler"}\n'
        ),
    ],
)
def test_std_errors_split_settings_rejects_formatter_and_bad_handler(
    tmp_path: Path, prod_settings: str
) -> None:
    settings = """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "EXCEPTION_HANDLER": "drf_standardized_errors.handler.exception_handler",
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    handlers = """
from drf_standardized_errors.handler import ExceptionHandler

class BadHandler(ExceptionHandler):
    def run(self):
        return None
"""
    assert (
        _statuses(
            _make_app(
                tmp_path,
                settings,
                views,
                extra={"proj/prod_settings.py": prod_settings, "proj/handlers.py": handlers},
            )
        )[("/api/items/", "GET")]
        == "not_determined"
    )


@pytest.mark.parametrize(
    "prod_settings",
    [
        (
            "from proj.settings import DEFAULT_RENDERER_CLASSES\n"
            'DEFAULT_RENDERER_CLASSES.append("proj.renderers.CustomRenderer")\n'
        ),
        (
            "from proj.settings import DEFAULT_RENDERER_CLASSES as R\n"
            'R.append("proj.renderers.CustomRenderer")\n'
        ),
        (
            "from proj.settings import DEFAULT_RENDERER_CLASSES\n"
            'DEFAULT_RENDERER_CLASSES += ["proj.renderers.CustomRenderer"]\n'
        ),
    ],
)
def test_renderer_var_rejects_cross_module_mutation(tmp_path: Path, prod_settings: str) -> None:
    settings = """
DEFAULT_RENDERER_CLASSES = ["rest_framework.renderers.JSONRenderer"]
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": DEFAULT_RENDERER_CLASSES,
}
"""
    views = """
from rest_framework.views import APIView
from rest_framework.response import Response

class ItemView(APIView):
    def get(self, request):
        return Response({})
"""
    assert (
        _statuses(
            _make_app(tmp_path, settings, views, extra={"proj/prod_settings.py": prod_settings})
        )[("/api/items/", "GET")]
        == "not_determined"
    )
