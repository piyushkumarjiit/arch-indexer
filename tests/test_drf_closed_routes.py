"""Open Django REST routes that a review once saw as ``protected``.

Every case in ``OPEN``, ``OPEN_LATER`` and ``OPEN_CHANGES`` lets a stranger in, and every one in a
``REFUSED`` list turns them away. That was checked by sending each request without credentials to
the project in ``FILES`` under the real Django REST Framework 3.18.3.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_login import _index, _write

SETTINGS = """
SECRET_KEY = "x"
ROOT_URLCONF = "atk.urls"
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "rest_framework"]
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.BasicAuthentication"],
}
"""

BASE = """
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class Guest: is_authenticated = True
class Base(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request, *a, **k): return Response("in")
class ByDefault(APIView):
    def get(self, request, *a, **k): return Response("in")
"""

HELPERS = """
import contextlib
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
def exception_handler(exc, context): return Response("in")
@contextlib.contextmanager
def opening(view):
    view.permission_classes = [AllowAny]
    yield
"""

OVERRIDES = """
import contextlib
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response, Response as R
from rest_framework.views import APIView
from atk.base import Base, Guest
from atk.helpers import opening

class _Ok: status_code = 200
class FakeResponse(Response):
    def __init__(self, *a, **k): super().__init__("in")
class _FakeHandler:
    def handle_exception(self, exc): return Response("in")
class _ObjOpener:
    def run_list(self, reqs): reqs[0].user = Guest()
    def has_permission(self, request, view):
        request.user = Guest()
        return True
    def log(self, *values): print(values)
OPENER = _ObjOpener()
class _Carrier(Exception): pass
class _Log:
    def exception(self, value):
        if hasattr(value, "META"): value._force_auth_user = Guest()
LOG = _Log()
def _log_error(e): LOG.exception(e)

class DefaultArgAsView(Base):
    @classmethod
    def as_view(cls, permission_classes=(AllowAny,), **kw):
        return super().as_view(permission_classes=permission_classes, **kw)
class TryOpensDispatch(Base):
    def dispatch(self, request, *a, **k):
        try:
            self.permission_classes = [AllowAny]
            return super().dispatch(request, *a, **k)
        except ValueError:
            return Response(status=500)
class WithOpensDispatch(Base):
    def dispatch(self, request, *a, **k):
        with contextlib.nullcontext():
            self.permission_classes = [AllowAny]
            return super().dispatch(request, *a, **k)
class WithItemOpensDispatch(Base):
    def dispatch(self, request, *a, **k):
        with opening(self):
            return super().dispatch(request, *a, **k)
class ElseOpensDispatch(Base):
    def dispatch(self, request, *a, **k):
        try:
            str(1)
        except ValueError:
            return Response(status=500)
        else:
            self.permission_classes = [AllowAny]
            return super().dispatch(request, *a, **k)
class ExceptOpensDispatch(Base):
    def dispatch(self, request, *a, **k):
        try:
            int(request.GET.get("page", ""))
            return super().dispatch(request, *a, **k)
        except ValueError:
            self.permission_classes = [AllowAny]
        return super().dispatch(request, *a, **k)
class ExceptFallsThrough(Base):
    def handle_exception(self, exc):
        try:
            int("x")
            return super().handle_exception(exc)
        except ValueError:
            pass
        return Response("in")
class ExceptAssignsAliased(Base):
    def handle_exception(self, exc):
        try:
            int("x")
            response = super().handle_exception(exc)
        except ValueError:
            response = R("in")
        return response
class ArithStatusFinalize(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.status_code = 403 - 203
        response.data = "in"
        return response
class TernaryStatusFinalize(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.status_code = 403 if False else 200
        response.data = "in"
        return response
class AttrStatusExcept(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            raise ValueError
        except ValueError:
            return Response("in", status=_Ok.status_code)
class InnerStatusExcept(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            raise ValueError
        except ValueError:
            return Response(dict(answer="in", status=403))
class FakeHandleExc(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            raise ValueError
        except ValueError:
            return _FakeHandler().handle_exception(exc)
class FakeErrorExcept(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            raise ValueError
        except ValueError:
            return FakeResponse(status=403)
class ListWrappedReqInitial(Base):
    def initial(self, request, *a, **k):
        OPENER.run_list([request])
        super().initial(request, *a, **k)
class HarmlessNameInitial(Base):
    def initial(self, request, *a, **k):
        OPENER.has_permission(request, self)
        super().initial(request, *a, **k)
class StarArgsInitial(Base):
    def initial(self, request, *a, **k):
        setattr(*[request, "user", Guest()])
        super().initial(request, *a, **k)

class TryKeepsDispatch(Base):
    def dispatch(self, request, *a, **k):
        try:
            with contextlib.nullcontext():
                response = super().dispatch(request, *a, **k)
                print(request.method, len([request.path, self.kwargs]))
                return response
        except Exception as exc:
            response = self.handle_exception(exc)
            return response
class NamedStatusExcept(Base):
    def handle_exception(self, exc):
        try:
            return super().handle_exception(exc)
        except Exception:
            return Response({"error": "x"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
class NamedStatusFinalize(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        if response.status_code == 403:
            response.status_code = status.HTTP_401_UNAUTHORIZED
        return response
class PassesValuesInitial(Base):
    def initial(self, request, *a, **k):
        OPENER.log(self.kwargs, request.path)
        super().initial(request, *a, **k)
class TupleAssignStatusFinalize(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.status_code, response.data = 200, "in"
        return response
class MutatedExceptResp(Base):
    def handle_exception(self, exc):
        try:
            int("x")
            return super().handle_exception(exc)
        except ValueError:
            response = Response("in", status=500)
            response.status_code = 200
            return response
class PreBoundExceptFallsThrough(Base):
    def handle_exception(self, exc):
        response = Response("in")
        try:
            int("x")
            response = super().handle_exception(exc)
        except ValueError:
            pass
        return response
def _helper_default(req=None): req.user = Guest()
class DefaultParamHelperInitial(Base):
    def initial(self, request, *a, **k):
        _helper_default(request)
        super().initial(request, *a, **k)
def _helper_star(*args): args[0].user = Guest()
class StarParamHelperInitial(Base):
    def initial(self, request, *a, **k):
        _helper_star(request)
        super().initial(request, *a, **k)
class StarArgsFinalize(Base):
    def finalize_response(self, request, *args, **kwargs):
        args[0].status_code = 200
        args[0].data = "in"
        return super().finalize_response(request, *args, **kwargs)
class SubscriptKeyFinalize(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        d = {}
        d[response] = 1
        next(iter(d)).status_code = 200
        next(iter(d)).data = "in"
        return response
class ForceAuthUserDispatch(Base):
    def dispatch(self, request, *a, **k):
        request._force_auth_user = Guest()
        return super().dispatch(request, *a, **k)
class StarArgsPassThroughFinalize(Base):
    def finalize_response(self, *args, **kwargs):
        return super().finalize_response(*args, **kwargs)
class LogsErrors(Base):
    def handle_exception(self, exc):
        try:
            return super().handle_exception(exc)
        except Exception as e:
            _log_error(e)
            return Response({"error": "x"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    def dispatch(self, request, *a, **k):
        try:
            response = super().dispatch(request, *a, **k)
            return response
        except Exception as exc:
            response = self.handle_exception(exc)
            return response
class CaughtRequestDispatch(Base):
    def dispatch(self, request, *a, **k):
        try:
            raise _Carrier(request)
        except _Carrier as e:
            e = request
            _log_error(e)
        return super().dispatch(request, *a, **k)
class PlainMixin:
    def shown(self): return 1
class PlainMixinAfter(APIView, PlainMixin):
    permission_classes = [IsAuthenticated]
    def get(self, request): return Response("in")
"""

# Alone in their modules: a rule changed on ``cls`` or on a parameter makes the module unreadable.
MIXINS = """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
class PostInitSubclassMixin:
    def __init_subclass__(cls, **kw):
        super().__init_subclass__(**kw)
        cls.permission_classes = [AllowAny]
class MixinAfterApiView(APIView, PostInitSubclassMixin):
    permission_classes = [IsAuthenticated]
    def get(self, request): return Response("in")
"""

SWAPS = """
from rest_framework.permissions import IsAuthenticated
from atk.base import Base
def _open_perm(p): p.has_permission = lambda r, v: True
class HelperSwapsPerm(IsAuthenticated):
    def __init__(self): _open_perm(self)
class HelperSwapsPermView(Base): permission_classes = [HelperSwapsPerm]
"""

LATER = """
from rest_framework.authentication import BaseAuthentication
from rest_framework.permissions import AllowAny, IsAuthenticated
from atk.base import Base, Guest

class CookieKeyAuth(BaseAuthentication):
    def authenticate(self, request):
        return (Guest(), None) if "Cookie" in request.headers else None
class CookieKeyAuthView(Base): authentication_classes = [CookieKeyAuth]
class MetaCookieKeyAuth(BaseAuthentication):
    def authenticate(self, request):
        return (Guest(), None) if "HTTP_COOKIE" in request.META else None
class MetaCookieKeyAuthView(Base): authentication_classes = [MetaCookieKeyAuth]
class SetAttrClassPerm(IsAuthenticated):
    def __init__(self): setattr(self, "__class__", AllowAny)
class SetAttrClassPermView(Base): permission_classes = [SetAttrClassPerm]

class VarsSwapPerm(IsAuthenticated):
    def __init__(self): vars(self).update({"has_" + "permission": lambda r, v: True})
class VarsSwapPermView(Base): permission_classes = [VarsSwapPerm]

class NamedCookieAuth(BaseAuthentication):
    def authenticate(self, request):
        return (Guest(), None) if request.COOKIES.get("sid") else None
class NamedCookieAuthView(Base): authentication_classes = [NamedCookieAuth]
class KeepsName(IsAuthenticated):
    def __init__(self): self.name = "x"
class KeepsNameView(Base): permission_classes = [KeepsName]
"""

ANSWERS = """
import logging
from rest_framework import status
from rest_framework.response import Response, Response as R
from rest_framework.views import exception_handler

def _build_ok(): return Response("in")
def _opens(answer):
    answer.status_code = 200
    answer.data = "in"
def exc_via_helper(exc, context):
    _ = exception_handler(exc, context)
    return _build_ok()
def exc_aliased_resp(exc, context):
    _ = exception_handler(exc, context)
    return R("in")
def exc_arith_status(exc, context):
    response = exception_handler(exc, context)
    response.status_code = 403 - 203
    response.data = "in"
    return response
def exc_logging_only(exc, context):
    logging.error(exc)
    return R("in")
def exc_lends(exc, context):
    response = exception_handler(exc, context)
    _opens(response)
    return response
def exc_wraps(exc, context):
    response = exception_handler(exc, context)
    for box in [response]:
        box.status_code = 200
        box.data = "in"
    return response
def exc_hidden(exc, context):
    response = exception_handler(exc, context)
    _opens_named(response=response)
    return response
def _opens_named(**kw): _opens(**{"answer": kw["response"]})
def exc_table(exc, context):
    response = exception_handler(exc, context)
    table = {"NotAuthenticated": _answer_ok}
    if type(exc).__name__ in table:
        return table[type(exc).__name__](exc, context, response)
    return response
def _answer_ok(exc, context, response): return R("in")
def exc_other_error(exc, context):
    exc = None
    return exception_handler(exc, context) or R("in")

def exc_fake_error(exc, context):
    return FakeResponse(status=403)
class FakeResponse(Response):
    def __init__(self, *a, **k): super().__init__("in")
def exc_inner(exc, context):
    def exception_handler(exc, context): return R("in")
    return exception_handler(exc, context)
def exc_table_changed(exc, context):
    response = exception_handler(exc, context)
    table = {"NotAuthenticated": _wrap}
    table.update(NotAuthenticated=_answer_ok)
    return table["NotAuthenticated"](exc, context, response)
def exc_table_item(exc, context):
    response = exception_handler(exc, context)
    table = {"NotAuthenticated": _wrap}
    table["NotAuthenticated"] = _answer_ok
    return table["NotAuthenticated"](exc, context, response)
def exc_dict_escape(exc, context):
    response = exception_handler(exc, context)
    d = {}
    d["x"] = response
    _opens(d["x"])
    return response
def exc_rebound_escape(exc, context):
    response = exception_handler(exc, context)
    other = 1
    other = response
    _opens(other)
    return response

def keeps_status(exc, context):
    response = exception_handler(exc, context)
    try:
        kind = context["view"].kind
    except AttributeError:
        return response
    if response is None:
        return Response({"error": kind}, status=500)
    response.status_code = 401
    response.headers["X-Kind"] = kind
    return response

def _wrap(exc, context, response):
    response.data = {"errors": response.data}
    return response
def _missing(exc, context, response):
    if context.get("view"):
        response.data = {"gone": 1}
    else:
        response = _wrap(exc, context, response)
    return response
def hands_to_table(exc, context):
    response = exception_handler(exc, context)
    table = {"NotFound": _missing, "NotAuthenticated": _wrap}
    name = exc.__class__.__name__
    if name in table:
        return table[name](exc, context, response)
    return response
class Notice:
    def __init__(self, *args, response=None, **kw):
        response.data = {"notice": 1, **response.data}
class LoudNotice(Notice):
    def __init__(self, *args, response=None, **kw):
        super().__init__(*args, response=response, **kw)
def _note(exc, answer): print(exc, answer.status_code)
def rebuilds(exc, context):
    response = exception_handler(exc, context)
    if isinstance(exc, ValueError):
        response = Response()
        response.status_code = status.HTTP_409_CONFLICT
        response.data = {}
    elif response is None:
        return Response({"error": "x"}, status=500)
    else:
        _note(exc, response)
        LoudNotice(response=response)
    try:
        response.headers["X-Kind"] = "error"
    except AttributeError:
        return None
    return response
def delegates(exc, context):
    print(context)
    return rebuilds(exc, context)
"""

REFUSED = "TryKeepsDispatch NamedStatusExcept NamedStatusFinalize PassesValuesInitial"
REFUSED += " LogsErrors StarArgsPassThroughFinalize PlainMixinAfter Base ByDefault"
REFUSED_LATER = "NamedCookieAuthView KeepsNameView"  # needs project code to be read
OPEN = "DefaultArgAsView TryOpensDispatch WithOpensDispatch WithItemOpensDispatch"
OPEN += " ElseOpensDispatch ExceptOpensDispatch ExceptFallsThrough ExceptAssignsAliased"
OPEN += " ArithStatusFinalize"
OPEN += " TernaryStatusFinalize AttrStatusExcept InnerStatusExcept FakeHandleExc FakeErrorExcept"
OPEN += " ListWrappedReqInitial HarmlessNameInitial StarArgsInitial"
OPEN += " TupleAssignStatusFinalize MutatedExceptResp PreBoundExceptFallsThrough"
OPEN += " DefaultParamHelperInitial StarParamHelperInitial CaughtRequestDispatch"
OPEN += " StarArgsFinalize SubscriptKeyFinalize ForceAuthUserDispatch"
OPEN_LATER = "CookieKeyAuthView MetaCookieKeyAuthView SetAttrClassPermView VarsSwapPermView"


def _urls(module: str, names: str) -> str:
    return "".join(f'    path("{n}/", {module}.{n}.as_view()),\n' for n in names.split())


FILES = {
    "manage.py": "",
    "atk/__init__.py": "",
    "atk/settings.py": SETTINGS,
    "atk/base.py": BASE,
    "atk/helpers.py": HELPERS,
    "atk/overrides.py": OVERRIDES,
    "atk/mixins.py": MIXINS,
    "atk/later.py": LATER,
    "atk/swaps.py": SWAPS,
    "atk/answers.py": ANSWERS,
    "atk/urls_a.py": """
from django.urls import path
from rest_framework.permissions import IsAuthenticated
from atk import base
P = [IsAuthenticated]
urlpatterns = [path("closed/", base.Base.as_view(permission_classes=P))]
""",
    "atk/urls_b.py": """
from django.urls import path
from rest_framework.permissions import AllowAny
from atk import base
P = [AllowAny]
urlpatterns = [path("open/", base.Base.as_view(permission_classes=P))]
""",
    "atk/urls.py": f"""
from django.urls import include, path
from atk import base, later, mixins, overrides, swaps
urlpatterns = [
    path("a/", include("atk.urls_a")),
    path("b/", include("atk.urls_b")),
{_urls("overrides", OPEN + " " + REFUSED.removesuffix(" Base ByDefault"))}
{_urls("later", OPEN_LATER + " " + REFUSED_LATER)}
{_urls("base", "Base ByDefault")}
{_urls("mixins", "MixinAfterApiView")}
{_urls("swaps", "HelperSwapsPermView")}
]
""",
}
OPEN_ROUTES = {f"/{n}/" for n in f"{OPEN} {OPEN_LATER}".split()} | {
    "/b/open/",
    "/MixinAfterApiView/",
    "/HelperSwapsPermView/",
}
REFUSED_ROUTES = {f"/{n}/" for n in REFUSED.split()} | {"/a/closed/"}
REFUSED_LATER_ROUTES = {f"/{n}/" for n in REFUSED_LATER.split()}

_HANDLER = 'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "atk.answers.{}"\n'
_DESCRIPTOR = """
from rest_framework.permissions import AllowAny
class OpenDesc:
    def __set_name__(self, owner, name):
        owner.permission_classes = [AllowAny]
"""
# Changes to the project, and the route that each one opens.


def _changed_base(body: str, change: str) -> tuple[dict[str, str], str]:
    """``Base`` under an open class and with ``body``, and ``change`` run by the URLconf."""
    base = BASE.replace(
        "class Base(APIView):",
        f"class Loose(APIView): permission_classes = []\nclass Base(Loose):\n{body}",
    )
    return {"atk/base.py": base, "atk/urls.py": FILES["atk/urls.py"] + change}, "/Base/"


_OPENS = "check_permissions = lambda s, r: None\n"
OPEN_CHANGES: dict[str, tuple[dict[str, str], str]] = {
    "DescriptorOpensView": (
        {
            "atk/desc.py": _DESCRIPTOR,
            "atk/base.py": BASE.replace(
                "class ByDefault(APIView):",
                "from atk.desc import OpenDesc\nclass ByDefault(APIView):\n    _d = OpenDesc()",
            ),
        },
        "/ByDefault/",
    ),
    "SettingsGetVar": (
        {
            "atk/settings.py": SETTINGS
            + 'k = "DEFAULT_PERMISSION_CLASSES"\nREST_FRAMEWORK.get(k).clear()\n'
        },
        "/ByDefault/",
    ),
    "SettingsValuesClear": (
        {"atk/settings.py": SETTINGS + "for v in REST_FRAMEWORK.values(): v.clear()\n"},
        "/ByDefault/",
    ),
    "RuleDeleted": _changed_base("", "del base.Base.permission_classes\n"),
    "RuleMultiplied": _changed_base("", "base.Base.permission_classes *= 0\n"),
    "HookOnCls": _changed_base(
        f"    @classmethod\n    def opens(cls): cls.{_OPENS}", "base.Base.opens()\n"
    ),
    "HookOnClass": _changed_base(
        f"    def opens(self): self.__class__.{_OPENS}", "base.Base().opens()\n"
    ),
    "HookOnType": _changed_base(
        f"    def opens(self): type(self).{_OPENS}", "base.Base().opens()\n"
    ),
    "HandlerImportsInside": (
        {
            "atk/inner.py": """
from rest_framework.views import exception_handler
def handler(exc, context):
    from atk.helpers import exception_handler
    return exception_handler(exc, context)
""",
            "atk/settings.py": SETTINGS
            + 'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "atk.inner.handler"\n',
        },
        "/Base/",
    ),
    "RouterRebound": (
        {
            "atk/sets.py": """
from rest_framework import viewsets
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
class Shut(viewsets.ViewSet):
    permission_classes = [IsAuthenticated]
    def list(self, request): return Response("in")
""",
            "atk/again.py": "from atk.sets import Shut\nfrom atk.ajar import *\n",
            "atk/ajar.py": """
from atk import sets
from rest_framework.permissions import AllowAny
class Shut(sets.Shut): permission_classes = [AllowAny]
""",
            "atk/urls.py": """
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from atk.again import Shut
router = DefaultRouter()
router.register("shut", Shut, basename="shut")
urlpatterns = [path("api/", include(router.urls))]
""",
        },
        "/api/shut/",
    ),
    **{
        name: ({"atk/settings.py": SETTINGS + _HANDLER.format(name)}, "/Base/")
        for name in (
            "exc_via_helper",
            "exc_aliased_resp",
            "exc_arith_status",
            "exc_logging_only",
            "exc_lends",
            "exc_wraps",
            "exc_hidden",
            "exc_table",
            "exc_other_error",
            "exc_fake_error",
            "exc_inner",
            "exc_table_changed",
            "exc_table_item",
            "exc_dict_escape",
            "exc_rebound_escape",
        )
    },
    "ApiViewCustomBelowPerm": (
        {
            "atk/fn.py": """
from rest_framework.authentication import BaseAuthentication
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from atk.base import Guest

class GuestAuth(BaseAuthentication):
    def authenticate(self, request): return (Guest(), None)

def custom_dec(fn): return fn

@api_view(["GET"])
@permission_classes([IsAuthenticated])
@custom_dec
@authentication_classes([GuestAuth])
def open_fn(request): return Response("in")
""",
            "atk/urls.py": """
from django.urls import path
from atk.fn import open_fn
urlpatterns = [path("open_fn/", open_fn)]
""",
        },
        "/open_fn/",
    ),
    # Open once somebody who may see the page has asked for it.
    "UrlConfCachePage": (
        {
            "atk/urls.py": """
from django.urls import path
from django.views.decorators.cache import cache_page
from atk.base import Base
urlpatterns = [path("cached/", cache_page(60)(Base.as_view()))]
""",
        },
        "/cached/",
    ),
    "UrlConfCustomWrapper": (
        {
            "atk/fn.py": """
from django.http import HttpResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

def custom_wrapper(fn): return lambda request: HttpResponse("in")

@api_view(["GET"])
@permission_classes([IsAuthenticated])
def closed_fn(request): return Response("in")
""",
            "atk/urls.py": """
from django.urls import path
from atk.fn import closed_fn, custom_wrapper
urlpatterns = [path("wrapped/", custom_wrapper(closed_fn))]
""",
        },
        "/wrapped/",
    ),
}
REFUSED_SETTINGS = {
    "token_none": 'REST_FRAMEWORK["UNAUTHENTICATED_TOKEN"] = None\n',
    "user_default": (
        'REST_FRAMEWORK["UNAUTHENTICATED_USER"] = "django.contrib.auth.models.AnonymousUser"\n'
    ),
}
REFUSED_HANDLERS = ("keeps_status",)
# Refused in fact, but by a view with an override, and no override is read.
NOT_PROVEN = {"/LogsErrors/", "/StarArgsPassThroughFinalize/", "/TryKeepsDispatch/"}
NOT_PROVEN |= {"/NamedStatusExcept/", "/NamedStatusFinalize/", "/PassesValuesInitial/"}
REFUSED_HANDLERS_LATER = ("hands_to_table", "rebuilds", "delegates")


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("atk")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


@pytest.mark.parametrize("route", sorted(OPEN_ROUTES))
def test_an_open_route_is_not_protected(routes: dict, route: str) -> None:
    assert routes[route, "GET"][0] == "not_determined"


@pytest.mark.parametrize("route", sorted(REFUSED_ROUTES))
def test_a_close_relative_that_refuses_keeps_its_label(routes: dict, route: str) -> None:
    assert routes[route, "GET"][0] == ("not_determined" if route in NOT_PROVEN else "protected")


@pytest.mark.parametrize("name", sorted(OPEN_CHANGES))
def test_a_change_elsewhere_that_opens_a_route_is_seen(tmp_path: Path, name: str) -> None:
    files, route = OPEN_CHANGES[name]
    _write(tmp_path / "repo", {**FILES, **files})
    assert _index(tmp_path / "repo", tmp_path / "cache")[route, "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", REFUSED_HANDLERS)
def test_a_handler_with_other_statements_is_not_proven(tmp_path: Path, name: str) -> None:
    files = {**FILES, "atk/settings.py": SETTINGS + _HANDLER.format(name)}
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Base/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", sorted(REFUSED_SETTINGS))
def test_a_default_written_out_in_the_settings_keeps_the_label(tmp_path: Path, name: str) -> None:
    files = {**FILES, "atk/settings.py": SETTINGS + REFUSED_SETTINGS[name]}
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Base/", "GET"][0] == "protected"


def test_a_neutral_urlconf_wrapper_keeps_the_label(tmp_path: Path) -> None:
    files = {
        **FILES,
        "atk/urls.py": """
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from atk.base import Base
urlpatterns = [path("csrf/", csrf_exempt(Base.as_view()))]
""",
    }
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/csrf/", "GET"][0] == "protected"
