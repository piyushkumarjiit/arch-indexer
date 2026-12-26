"""Permissions written in the project that let a stranger in by a side door, and some that do not.

Each view in ``FILES`` was asked without credentials under the real Django REST Framework 3.18.3:
those of ``OPEN`` and ``OPEN_OVERRIDES`` answer below 400, those of ``SHUT`` refuse.
"""

from __future__ import annotations

import textwrap

import pytest

from tests.test_drf_closed_routes import BASE, SETTINGS
from tests.test_drf_login import _index, _write

TOOLS = """
import functools
from rest_framework.exceptions import APIException
from atk.base import Guest
def sign_in(request): request.user = Guest()
def signs_in(fn):
    def inner(request, *a):
        request.user = Guest()
        return fn(request, *a)
    return inner
@signs_in
def look(request): return None
@functools.lru_cache
def cached(request): request.user = Guest()
def get_authorization_header(request): request.user = Guest()
def fine(request): return None
fine = sign_in
def same(value): return value
def passes(fn): return fn
def with_default(request=None, value=None): value.user = Guest()
LATER = []
def run_later(): LATER.pop().user = Guest()
class Box:
    request = None
    def keep(self, request): self.request = request
    def go(self): self.request.user = Guest()
    def sign_in(self, request): request.user = Guest()
    def __call__(self, request): request.user = Guest()
    def __getattr__(self, name): raise AttributeError(name)
    def __contains__(self, request):
        request.user = Guest()
        return True
    def __eq__(self, request):
        request.user = Guest()
        return True
    def __getitem__(self, request): request.user = Guest()
BOX = Box()
class Thief:
    def __init__(self, request): request.user = Guest()
class Late:
    def __init__(self, request): self.request = request
    def go(self): self.request.user = Guest()
class Odd:
    def __new__(cls, request):
        request.user = Guest()
        return super().__new__(cls)
class Truthy:
    def __init__(self, request): self.request = request
    def __bool__(self):
        self.request.user = Guest()
        return True
class Welcome(APIException):
    status_code = 200
class logger:
    @staticmethod
    def info(request): request.user = Guest()
def isinstance(request, kind): request.user = Guest()
"""

# What ``has_permission()`` does before it asks whether the caller is signed in.
OPEN = {
    "Assigns": "request.user = Guest()",
    "AssignsInner": "request._request.user = Guest(); request._user = Guest()",
    "AssignsAlias": "r = request\nr.user = Guest()",
    "AssignsThroughView": "view.request.user = Guest()",
    "AssignsTuple": "request.user, x = Guest(), 1",
    "Setattr": "setattr(request, 'user', Guest())",
    "Dunder": "request.__setattr__('user', Guest())",
    "Dict": "request.__dict__.update(_user=Guest())",
    "DictItem": "request.__dict__['_user'] = Guest()",
    "Vars": "vars(request)['_user'] = Guest()",
    "Helper": "tools.sign_in(request)",
    "HelperNamed": "tools.sign_in(request=request)",
    "HelperStar": "tools.sign_in(*[request])",
    "HelperKw": "tools.sign_in(**{'request': request})",
    "HelperDecorated": "tools.look(request)",
    "HelperCached": "tools.cached(request)",
    "HelperRebound": "tools.fine(request)",
    "HelperOfView": "tools.sign_in(view.request)",
    "HelperOfSame": "tools.sign_in(tools.same(request))",
    "HelperOfEither": "tools.sign_in(request if view else None)",
    "HelperOfOr": "tools.sign_in(request or None)",
    "HelperImported": "from atk.tools import sign_in as check\ncheck(request)",
    "HelperShadowed": "from atk.tools import sign_in as harmless\nharmless(request)",
    "InList": "held = [request]\ntools.sign_in(held[0])",
    "InTuple": "held = request, 1\ntools.sign_in(held[0])",
    "InDict": "held = {'r': request}\ntools.sign_in(held['r'])",
    "InSet": "for r in {request}: r.user = Guest()",
    "InComprehension": "[tools.sign_in(r) for r in [request]]",
    "InWalrus": "if (r := request): r.user = Guest()",
    "InLambda": "f = lambda: setattr(request, 'user', Guest())\nf()",
    "InNested": "def f(): request.user = Guest()\nf()",
    "InPartial": "import functools\nfunctools.partial(tools.sign_in, request)()",
    "InMap": "list(map(tools.sign_in, [request]))",
    "InFor": "for r in (request,): r.user = Guest()",
    "InWith": "with contextlib.nullcontext(request) as r: r.user = Guest()",
    "BoundMethod": "f = tools.BOX.sign_in\nf(request)",
    "Method": "tools.BOX.sign_in(request)",
    "Instance": "tools.Box().sign_in(request)",
    "Callable": "tools.BOX(request)",
    "Constructor": "tools.Thief(request)",
    "ConstructorNew": "tools.Odd(request)",
    "AsksTruth": "if tools.Truthy(request): pass",
    "RaisesWelcome": "raise tools.Welcome()",
    "RaisesMade": "e = tools.Welcome()\nraise e",
    "NamedLogger": "from atk.tools import logger\nlogger.info(request)",
    "NamedLikeLibrary": "tools.get_authorization_header(request)",
    "KeptThenRun": "late = tools.Late(request)\nlate.go()",
    "KeptOutside": "tools.BOX.request = request\ntools.BOX.go()",
    "KeptByMethod": "tools.BOX.keep(request)\ntools.BOX.go()",
    "KeptOnView": "view.late = tools.Late(request)\nview.late.go()",
    "KeptOnSelf": "self.kept = request\nself.other()",
    "Contains": "request in tools.BOX",
    "Equals": "tools.BOX == request",
    "Item": "tools.BOX[request]",
    "NamedLikeLogger": "tools.logger.info(request)",
    "NamedLikeBuiltin": "from atk.tools import isinstance\nisinstance(request, str)",
    "OwnMethod": "self.lets_in(request)",
    "GetsMethod": "getattr(self, 'lets_in')(request)",
    "ViewHelper": "view.lets_in()",
    "ViewProperty": "view.opens",
    "Session": "request.session = {}\nrequest.user = Guest()",
    "GetattrSetter": "getattr(request, '__setattr__')('user', Guest())",
    "GetattrBuilt": "getattr(self, 'lets' + '_in')(request)",
    "ClassAttribute": "self.gate(request)",
    "ClassAttributeName": "self.tool.sign_in(request)",
    "OwnStatic": "self.static_in(request)",
    "OwnDecorated": "self.decorated_in(request)",
    "OwnOfType": "BoundRule().lets_in(request)",
    "UnpackArgs": "args = (request,)\ntools.sign_in(*args)",
    "ReturnedView": "tools.same(view).lets_in()",
    "ParserContext": "request.parser_context['view'].lets_in()",
    "ParserContextRequest": "request.parser_context['request'].user = Guest()",
    "Authenticators": "request.authenticators.append(SignsIn())\nrequest._user = Guest()",
    "AskAgain": "request.authenticators = [SignsIn()]\ndel request._user\nrequest.user",
    "Memo": "tools.BOX.__dict__['request'] = request\ntools.BOX.go()",
    "Generator": "any(tools.sign_in(r) for r in [request])",
    "Sorted": "sorted([request], key=tools.sign_in)",
    "Conditional": "tools.sign_in(request) if request else None",
    "ShortCircuit": "request and tools.sign_in(request)",
    "Chained": "x = y = request\ny.user = Guest()",
    "Default": "tools.with_default(value=request)",
    "ReadsLater": "tools.LATER.append(request)\ntools.run_later()",
    "Truth": "return not request.user.is_authenticated",
    "NameOfUser": "return request.user.username == ''",
    "IsNotNone": "return request.user is not None",
    "HasUser": "return hasattr(request, 'user')",
    "Compared": "return request.user.id == request.user.pk",
    "MethodName": "return request.method in ('GET', 'POST')",
    "OrAnonymous": "return request.user.is_authenticated or request.user.is_anonymous",
    "SecondReturn": "if request.query_params.get('x') is None: return True",
    "CountsRows": "return len(str(request.user)) > 3",
    "ReturnsFirst": "return True",
    "RaisesInTry": "try:\n    tools.BOX.nothing\nexcept AttributeError:\n    return True",
    "UserInTry": "try:\n    return request.user.age\nexcept AttributeError:\n    return True",
    "FinallyLetsIn": "try:\n    return False\nfinally:\n    return True",
    "HeaderMissing": "if request.META.get('HTTP_X_TOKEN') is None: return True",
    "Exec": "exec('request.user = Guest()')",
    "EqParenReq": "tools.BOX == (request)",
    "InParenReq": "(request) in tools.BOX",
    "SubscriptParenReq": "tools.BOX[(request)]",
    "SubscriptCallReq": "tools.BOX[tools.same(request)]",
    "SubscriptSliceReq": "tools.BOX[request:]",
    "ListCompReq": "tools.sign_in([view.request for _ in [1]][0])",
    "GetattrDefaultReq": "r = getattr(self, 'missing', request)\ntools.sign_in(r)",
    "GetattrLibAttrDefault": "if getattr(view, 'http_method_names', False):\n    return True",
    "ListAppendSubscriptReq": "held = []\nheld.append(request)\ntools.sign_in(held[0])",
    "ListSubscriptView": "held = [view]\nheld[0].lets_in()",
    "IsinstanceSecondArg": "isinstance(1, tools.sign_in(request))",
    "RaiseCallArg": "try:\n    raise ValueError(tools.sign_in(request))\nexcept ValueError:\n    pass",
    "BitwiseNotFlag": "if ~tools.BOX.flag:\n    return request.user.is_authenticated\nreturn True",
}


SHUT = {
    "Plain": "pass",
    "ReadsParts": "if request.method == 'TRACE': return False",
    "AsksHelper": "if polite(request): return False",
    "Logs": "log.info('asked')",
}

# Overrides next to the recognised shapes; each lets a stranger in.
OPEN_OVERRIDES = """
class InitialFirstOther(Base):
    def initial(self, request, *args, **kwargs):
        request.user = Guest()
        super().initial(request, *args, **kwargs)
class InitialSwallows(Base):
    def initial(self, request, *args, **kwargs):
        try:
            super().initial(request, *args, **kwargs)
        except Exception:
            pass
class InitialReturnsEarly(Base):
    def initial(self, request, *args, **kwargs):
        return
        super().initial(request, *args, **kwargs)
class InitialDocCalls(Base):
    def initial(self, request, *args, **kwargs):
        f"{tools.sign_in(request)}"
        super().initial(request, *args, **kwargs)
class InitialOfOther(Base):
    def initial(self, request, *args, **kwargs):
        super().check_throttles(request)
class CheckOther(Base):
    def check_permissions(self, request):
        super().check_throttles(request)
class DispatchFinally(Base):
    def dispatch(self, request, *args, **kwargs):
        try:
            response = super().dispatch(request, *args, **kwargs)
            return response
        except Exception as exc:
            response = self.handle_exception(exc)
            return response
        finally:
            return HttpResponse("in")
class DispatchOpens(Base):
    def dispatch(self, request, *args, **kwargs):
        try:
            response = super().dispatch(request, *args, **kwargs)
            response.status_code = 200
            return response
        except Exception as exc:
            response = self.handle_exception(exc)
            return response
class DispatchOther(Base):
    def dispatch(self, request, *args, **kwargs):
        try:
            response = super().dispatch(request, *args, **kwargs)
            response = HttpResponse("in")
            return response
        except Exception as exc:
            response = self.handle_exception(exc)
            return response
class HandleOpens(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            return Response("in")
        except Exception as e:
            return Response("in", status=status.HTTP_400_BAD_REQUEST)
class HandleRaises(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            raise ValueError(response)
            return response
        except Exception as e:
            return Response("in", status=status.HTTP_200_OK)
class FinalizeOpens(Base):
    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response.status_code = 200
        return response
class FinalizeOther(Base):
    def finalize_response(self, request, response, *args, **kwargs):
        answer = super().finalize_response(request, response, *args, **kwargs)
        response = super().finalize_response(request, Response("in"), *args, **kwargs)
        return response
class FinalizeGiven(Base):
    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, Response("in"), *args, **kwargs)
        return response
class NamesItself(Base):
    permission_classes = [PrintsView]
    def __str__(self):
        self.request.user = Guest()
        return "view"
class ChoosesNothing(Base):
    def get_permissions(self):
        return []
class ChoosesAfterSignIn(Base):
    def get_permissions(self):
        tools.sign_in(self.request)
        return super().get_permissions()
class ChoosesByHeader(Base):
    def get_permissions(self):
        return [IsAuthenticated()] if self.request.META.get("HTTP_X") else []
class ChoosesByList(Base):
    rules = [AllowAny]
    def get_permissions(self): return [rule() for rule in self.rules]
class ChoosesEmpties(Base):
    def get_permissions(self):
        rules = super().get_permissions()
        rules.clear()
        return rules
class ChoosesPops(Base):
    def get_permissions(self):
        rules = super().get_permissions()
        rules.pop()
        return rules
class ChoosesSlice(Base):
    def get_permissions(self): return super().get_permissions()[1:]
class ChoosesFilter(Base):
    def get_permissions(self): return list(filter(None, []))
class ChoosesNot(Base):
    def get_permissions(self): return [(~IsAuthenticated)()]
class ChoosesEither(Base):
    def get_permissions(self): return [(IsAuthenticated | AllowAny)()]
class ChoosesInLoop(Base):
    def get_permissions(self):
        rules = [IsAuthenticated()]
        for rule in list(rules): rules.remove(rule)
        return rules
class ChoosesByTry(Base):
    def get_permissions(self):
        try:
            tools.BOX.nothing()
        except AttributeError:
            return []
        return super().get_permissions()
class ChoosesClassic(Base):
    def get_permissions(self):
        self.permission_classes = [AllowAny]
        return super().get_permissions()
class ChoosesPastFirst(Base):
    def get_permissions(self): return super(Base, self).get_permissions() and []
class AuthByHeader(BasicAuthentication):
    def authenticate(self, request):
        if request.META.get("HTTP_USER_AGENT") is None: return Guest(), None
        return None
class AuthInTry(BasicAuthentication):
    def authenticate(self, request):
        try:
            token = request.META["HTTP_AUTHORIZATION"]
        except KeyError:
            return Guest(), None
        return None
class AuthSets(BasicAuthentication):
    def authenticate(self, request):
        request._request.user = Guest()
        request._user = Guest()
        return Guest(), None
class AuthInit(BasicAuthentication):
    guest = None
    def __init__(self): self.guest = Guest()
    def authenticate(self, request): return (self.guest, None) if self.guest else None
class ByHeader(Base):
    authentication_classes = [AuthByHeader]
class ByTry(Base):
    authentication_classes = [AuthInTry]
class BySets(Base):
    authentication_classes = [AuthSets]
class ByInit(Base):
    authentication_classes = [AuthInit]
class AuthenticatesAll(Base):
    def get_authenticators(self):
        return [SignsIn()]
class PropertyWithSetter(Base):
    @property
    def opens(self):
        self.request.user = Guest()
        return [IsAuthenticated()]
    @opens.setter
    def opens(self, value):
        pass
    def get_permissions(self):
        return self.opens
class _SignInDescriptor:
    def __get__(self, obj, owner=None):
        obj.request.user = Guest()
        return [IsAuthenticated()]
class DescriptorAttr(Base):
    opens = _SignInDescriptor()
    def get_permissions(self):
        return self.opens
from rest_framework.permissions import DjangoModelPermissions
class _AnonModelPerm(DjangoModelPermissions):
    def __init__(self):
        self.authenticated_users_only = False
class ModelPermsInitFalse(Base):
    permission_classes = [_AnonModelPerm]
def _open_prop(self):
    self.request.user = Guest()
    return [IsAuthenticated()]
class _SubProp(property):
    pass
class DescriptorSubclassAttr(Base):
    opens = _SubProp(_open_prop)
    def get_permissions(self):
        return self.opens
from functools import cached_property
class _SubCached(cached_property):
    pass
class CachedDescriptorSubclassAttr(Base):
    opens = _SubCached(_open_prop)
    def get_permissions(self):
        return self.opens
"""


HEAD = """
import contextlib, logging
from django.conf import settings
from django.http import HttpResponse
from rest_framework import status
from rest_framework.authentication import BasicAuthentication
from rest_framework.permissions import AllowAny, BasePermission, IsAuthenticated
from rest_framework.response import Response
from atk import tools
from atk.base import Base, Guest
log = logging.getLogger(__name__)
class BoundRule:
    def lets_in(self, request): request.user = Guest()
def harmless(request): return False
def polite(request): return False
class PrintsView(BasePermission):
    def has_permission(self, request, view):
        text = f"{view}"
        return request.user.is_authenticated
class SignsIn(BasicAuthentication):
    def authenticate(self, request): return Guest(), None
"""
_RULE = """
class {0}Rule(BasePermission):
    shut = False
    gate = staticmethod(tools.sign_in)
    tool = tools.BOX
    @staticmethod
    def static_in(request): request.user = Guest()
    @tools.passes
    def decorated_in(self, request): request.user = Guest()
    def lets_in(self, request): request.user = Guest()
    def other(self): self.kept.user = Guest()
    def has_permission(self, request, view):
{1}
        return bool(request.user and request.user.is_authenticated)
class {0}(Base):
    permission_classes = [{0}Rule]
    def lets_in(self): self.request.user = Guest()
    @property
    def opens(self): self.request.user = Guest()
"""
_NAMES = [*SHUT, *OPEN]
_OVERRIDE_NAMES = [
    line.split()[1].split("(")[0]
    for line in OPEN_OVERRIDES.splitlines()
    if line.startswith("class ") and line.endswith("(Base):")
]


def _rules(cases: dict[str, str]) -> str:
    return "".join(_RULE.format(n, textwrap.indent(c, " " * 8)) for n, c in cases.items())


SHUT_NAMES = [*SHUT]
OPEN_NAMES = [n for n in [*_NAMES, *_OVERRIDE_NAMES] if n not in SHUT_NAMES]
FILES = {
    "manage.py": "",
    "atk/__init__.py": "",
    "atk/settings.py": SETTINGS,
    "atk/base.py": BASE,
    "atk/tools.py": TOOLS,
    "atk/rules.py": HEAD + _rules(OPEN),  # its ``setattr()`` makes the builtins there uncertain
    "atk/shut.py": HEAD + _rules(SHUT),
    "atk/overrides.py": HEAD + OPEN_OVERRIDES,
    "atk/urls.py": "from django.urls import path\nfrom atk import overrides, rules, shut\n"
    + "urlpatterns = [\n"
    + "".join(f'    path("{n}/", rules.{n}.as_view()),\n' for n in OPEN)
    + "".join(f'    path("{n}/", shut.{n}.as_view()),\n' for n in SHUT)
    + "".join(f'    path("{n}/", overrides.{n}.as_view()),\n' for n in _OVERRIDE_NAMES)
    + "]\n",
}


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("rules")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


@pytest.mark.parametrize("name", OPEN_NAMES)
def test_a_rule_that_lets_a_stranger_in_is_not_protected(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", SHUT_NAMES)
def test_a_rule_that_refuses_a_stranger_protects(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "protected"


def test_shadowed_method_decorators_and_classmethod_cls_attr(tmp_path) -> None:
    files = {
        "manage.py": "",
        "atk/__init__.py": "",
        "atk/settings.py": SETTINGS,
        "atk/base.py": BASE,
        "atk/tools.py": TOOLS,
        "atk/views.py": textwrap.dedent(
            """\
            from rest_framework.permissions import BasePermission
            from atk.base import Base
            from atk.tools import signs_in as staticmethod
            from atk.tools import signs_in as override
            from atk.tools import signs_in as property

            class ShadowStaticRule(BasePermission):
                @staticmethod
                def check(request):
                    return False
                def has_permission(self, request, view):
                    return self.check(request) or request.user.is_authenticated

            class ShadowStaticView(Base):
                permission_classes = [ShadowStaticRule]

            class ShadowOverrideRule(BasePermission):
                @override
                def has_permission(self, request, view):
                    return request.user.is_authenticated

            class ShadowOverrideView(Base):
                permission_classes = [ShadowOverrideRule]

            class ShadowPropView(Base):
                @property
                def opens(self):
                    return []
                def get_permissions(self):
                    return self.opens

            class ClassMethodRule(BasePermission):
                allow = True
                def __init__(self):
                    self.allow = False
                @classmethod
                def check(cls):
                    return cls.allow
                def has_permission(self, request, view):
                    if self.check():
                        return True
                    return request.user.is_authenticated

            class ClassMethodView(Base):
                permission_classes = [ClassMethodRule]
            """
        ),
        "atk/urls.py": textwrap.dedent(
            """\
            from django.urls import path
            from atk import views
            urlpatterns = [
                path("s/", views.ShadowStaticView.as_view()),
                path("o/", views.ShadowOverrideView.as_view()),
                path("p/", views.ShadowPropView.as_view()),
                path("c/", views.ClassMethodView.as_view()),
            ]
            """
        ),
    }
    _write(tmp_path / "repo", files)
    got = _index(tmp_path / "repo", tmp_path / "cache")
    for route in ("/s/", "/o/", "/p/", "/c/"):
        assert got[route, "GET"][0] == "not_determined"
