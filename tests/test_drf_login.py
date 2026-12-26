"""Login rules of Django REST Framework views.

``FILES`` is a runnable Django project. ``PROTECTED``, ``PROTECTED_LATER`` and ``OPEN`` were checked
by sending each request to it without credentials under the real Django REST Framework 3.18.3.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import _django_rest_route_files, run_index
from arch_indexer.store import IndexStore

SETTINGS = """
SECRET_KEY = "x"
ROOT_URLCONF = "shop.urls"
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "rest_framework"]
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.BasicAuthentication"],
}
"""

PERMS = """
from django.conf import settings
from django.contrib.auth.models import Group
from rest_framework import permissions
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.permissions import SAFE_METHODS, BasePermission

class Member(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated)

class MemberChild(Member):
    message = "no"

class SuperMember(permissions.IsAuthenticated):
    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.is_staff

class ViaHelper(BasePermission):
    def has_permission(self, request, view):
        return self.signed_in(request.user)
    def signed_in(self, user):
        return not user.is_anonymous

class TokenOnly(BasePermission):
    def has_permission(self, request, view):
        return request.auth is not None

class WriteNeedsLogin(BasePermission):
    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return request.user.is_authenticated

class LoginRequired(BasePermission):
    pass

class IsAuthenticated(BasePermission):
    def has_permission(self, request, view):
        return True

class TruthyUser(BasePermission):
    def has_permission(self, request, view):
        if request.user:
            return True
        return False

class NotNoneUser(BasePermission):
    def has_permission(self, request, view):
        return request.user is not None

class OwnerOnly(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.owner == request.user

class StrangersOnly(BasePermission):
    def has_permission(self, request, view):
        return not request.user.is_authenticated

class ViewFlag(BasePermission):
    def has_permission(self, request, view):
        return getattr(view, "public", False) or request.user.is_authenticated

class ActionFlag(BasePermission):
    def has_permission(self, request, view):
        if view.action in ("list", "stats"):
            return True
        return request.user.is_authenticated

class SettingFlag(BasePermission):
    def has_permission(self, request, view):
        if getattr(settings, "OPEN_SHOP", True):
            return True
        return request.user.is_authenticated

class Swallows(BasePermission):
    def has_permission(self, request, view):
        try:
            return request.user.profile.active
        except AttributeError:
            return True

class AnyOf(BasePermission):
    def has_permission(self, request, view):
        return any([request.user.is_authenticated, request.method == "GET"])

class LooseModel(permissions.DjangoModelPermissions):
    authenticated_users_only = False

class MakesGuest(BasePermission):
    def has_permission(self, request, view):
        request.user = Guest()
        return True

class NotBanned(BasePermission):
    def has_permission(self, request, view):
        return not Group.objects.filter(name=request.user.id).exists()

class Listed(BasePermission):
    def has_permission(self, request, view):
        return Group.objects.filter(user=request.user.id).exists()

class CallsOther(BasePermission):
    def has_permission(self, request, view):
        if not permissions.IsAuthenticated().has_permission(request, view):
            return False
        return Group.objects.exists()

class HasRole(BasePermission):
    def __init__(self, role=None):
        self.role = role
    def has_permission(self, request, view):
        return self.role is None or request.user.is_staff

class UnlessRole(BasePermission):
    def __init__(self, role=None):
        self.role = role
    def has_permission(self, request, view):
        return self.role is not None or request.user.is_staff

class NameDiffers(BasePermission):
    def has_permission(self, request, view):
        return request.user.username != "blocked"

class NoId(BasePermission):
    def has_permission(self, request, view):
        return request.user.pk is None

class FalseTest(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated is not None

class HasGroup(BasePermission):
    def has_permission(self, request, view):
        return request.user.groups.filter(name="x").exists()

class HasPerm(BasePermission):
    def has_permission(self, request, view):
        return request.user.has_perm("shop.sell")

class Guest:
    is_authenticated = True

class GuestAuth(BaseAuthentication):
    def authenticate(self, request):
        if not get_authorization_header(request).split():
            return Guest(), None
        return None

class TokenAuth(BaseAuthentication):
    def authenticate(self, request):
        header = get_authorization_header(request).split()
        if not header or header[0].lower() != b"token":
            return None
        return Guest(), header[1]
"""

VIEWS = """
import functools
import os
from contextlib import suppress
from django.conf import settings
from django.http import HttpResponse
from rest_framework import generics, permissions, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.permissions import (
    AllowAny, IsAdminUser, IsAuthenticated, IsAuthenticatedOrReadOnly)
from rest_framework.response import Response
from rest_framework.views import APIView
from shop import perms

class Base(APIView):
    def get(self, request, *a, **k):
        return Response("in")
    def post(self, request, *a, **k):
        return Response("in")

class Default(Base): pass
class Admin(Base): permission_classes = [IsAdminUser]
class Member(Base): permission_classes = (perms.Member,)
class MemberChild(Base): permission_classes = [perms.MemberChild]
class SuperMember(Base): permission_classes = [perms.SuperMember]
class ViaHelper(Base): permission_classes = [perms.ViaHelper]
class TokenOnly(Base): permission_classes = [perms.TokenOnly]
class Both(Base): permission_classes = [AllowAny, IsAuthenticated]
class AndOp(Base): permission_classes = [AllowAny & IsAuthenticated]
class OrClosed(Base): permission_classes = [IsAdminUser | perms.Member]
class Added(Base): permission_classes = [AllowAny] + [IsAuthenticated]
class Model(Base): permission_classes = [permissions.DjangoModelPermissions]
class TokenAuth(Base): authentication_classes = [perms.TokenAuth]
class Closed(Base): permission_classes = [IsAuthenticated]
class Open(Base): permission_classes = [AllowAny]
class ClosedFirst(Closed, Open): pass
class OpenFirst(Open, Closed): pass
class ViaGet(Base):
    permission_classes = [AllowAny]
    def get_permissions(self):
        return [*super().get_permissions(), IsAuthenticated()]
class SafeInitial(Base):
    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.extra = 1

class ReadOnly(Base): permission_classes = [IsAuthenticatedOrReadOnly]
class WriteLogin(Base): permission_classes = [perms.WriteNeedsLogin]
class ByMethod(Base):
    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return super().get_permissions()

class Empty(Base): permission_classes = []
class LoginRequired(Base): permission_classes = [perms.LoginRequired]
class FakeName(Base): permission_classes = [perms.IsAuthenticated]
class TruthyUser(Base): permission_classes = [perms.TruthyUser]
class NotNoneUser(Base): permission_classes = [perms.NotNoneUser]
class OwnerOnly(Base): permission_classes = [perms.OwnerOnly]
class StrangersOnly(Base): permission_classes = [perms.StrangersOnly]
class NotOp(Base): permission_classes = [~IsAuthenticated]
class OrOpen(Base): permission_classes = [IsAuthenticated | AllowAny]
class NotObject(Base): permission_classes = [~perms.OwnerOnly | AllowAny]
class ViewFlag(Base):
    permission_classes = [perms.ViewFlag]
    public = True
class SettingFlag(Base): permission_classes = [perms.SettingFlag]
class Swallows(Base): permission_classes = [perms.Swallows]
class AnyOf(Base): permission_classes = [perms.AnyOf]
class GuestAuth(Base): authentication_classes = [perms.GuestAuth]
class NoInitial(Base):
    def initial(self, request, *args, **kwargs):
        self.format_kwarg = None
        self.headers = {}
        from rest_framework.renderers import JSONRenderer
        request.accepted_renderer, request.accepted_media_type = JSONRenderer(), "application/json"
class NoCheck(Base):
    def check_permissions(self, request):
        pass
class LateCheck(Base):
    def check_permissions(self, request):
        if request.method == "POST":
            super().check_permissions(request)
class NoDenial(Base):
    def permission_denied(self, request, message=None, code=None):
        pass
class EarlyDispatch(Base):
    def dispatch(self, request, *args, **kwargs):
        if "secret" not in request.GET:
            return HttpResponse("in")
        return super().dispatch(request, *args, **kwargs)
class SwallowedCheck(Base):
    def check_permissions(self, request):
        try:
            super().check_permissions(request)
        except Exception:
            pass
class SetsUser(Base):
    def initial(self, request, *args, **kwargs):
        request.user = perms.Guest()
        super().initial(request, *args, **kwargs)
class Conditional(Base):
    permission_classes = [IsAuthenticated]
    if os.environ.get("NOPE") is None:
        permission_classes = [AllowAny]
class Twice(Base):
    permission_classes = [IsAuthenticated]
    permission_classes = [AllowAny]
class Patched(Base): permission_classes = [IsAuthenticated]
Patched.permission_classes = [AllowAny]
class PropertyOpen(Base):
    @property
    def permission_classes(self):
        return [AllowAny]
class SelfSet(Base):
    def get_permissions(self):
        self.permission_classes = [AllowAny]
        return super().get_permissions()

class CallsOther(Base): permission_classes = [perms.CallsOther]
class Listed(Base): permission_classes = [perms.Listed]
class HasGroup(Base): permission_classes = [perms.HasGroup]
class RoleGiven(Base):
    permission_classes = [functools.partial(perms.HasRole, "x")]
class RolePartial(Base):
    permission_classes = [functools.partial(perms.UnlessRole, "x")]
class RoleKeyword(Base):
    def get_permissions(self): return [perms.UnlessRole(role="x")]
class RolePlaced(Base):
    def get_permissions(self): return [perms.UnlessRole("x")]
class RoleSplat(Base):
    def get_permissions(self): return [perms.UnlessRole(**{"role": "x"})]
class RoleNone(Base): permission_classes = [perms.UnlessRole]
class HasPerm(Base): permission_classes = [perms.HasPerm]
SHARED = [IsAuthenticated]
class Shared(Base): permission_classes = SHARED
class InitSets(Closed):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.permission_classes = [AllowAny]
class DispatchSets(Closed):
    def dispatch(self, request, *args, **kwargs):
        self.permission_classes = [AllowAny]
        return super().dispatch(request, *args, **kwargs)
class Typed(Base): permission_classes: list = [IsAuthenticated]
class NotBanned(Base): permission_classes = [perms.NotBanned]
class RoleOpen(Base): permission_classes = [perms.HasRole]
class NameDiffers(Base): permission_classes = [perms.NameDiffers]
class NoId(Base): permission_classes = [perms.NoId]
class FalseTest(Base): permission_classes = [perms.FalseTest]
class MakesGuest(Base): permission_classes = [perms.MakesGuest, IsAuthenticated]
class Ternary(Base):
    permission_classes = [AllowAny] if not settings.DEBUG else [IsAuthenticated]
class Suppressed(Base):
    def check_permissions(self, request):
        with suppress(Exception):
            super().check_permissions(request)
class EarlyMixin:
    def dispatch(self, request, *args, **kwargs):
        return HttpResponse("in")
class MixedIn(EarlyMixin, Base): pass
def shortcut(fn):
    def inner(*args, **kwargs):
        return HttpResponse("in")
    return inner
class DecoratedDispatch(Base):
    @shortcut
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)
class GuestInGet(Base):
    def get_permissions(self):
        self.request.user = perms.Guest()
        return super().get_permissions()

@api_view(["GET"])
def fn_default(request): return Response("in")
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def fn_closed(request): return Response("in")
@api_view(["GET"])
@permission_classes([AllowAny])
def fn_open(request): return Response("in")

class Things(viewsets.ViewSet):
    permission_classes = [AllowAny]
    def list(self, request): return Response("in")
    def create(self, request): return Response("in")
    def get_permissions(self):
        if self.action == "create":
            self.permission_classes = [IsAuthenticated]
        return super().get_permissions()
    @action(detail=False, permission_classes=[AllowAny])
    def news(self, request): return Response("in")

class Shut(viewsets.ViewSet):
    permission_classes = [IsAuthenticated]
    def list(self, request): return Response("in")
    @action(detail=False, permission_classes=[AllowAny])
    def news(self, request): return Response("in")
    @action(detail=False)
    def stats(self, request): return Response("in")

class ByAction(viewsets.ViewSet):
    permission_classes = [perms.ActionFlag]
    def list(self, request): return Response("in")
    def create(self, request): return Response("in")
    @action(detail=False)
    def stats(self, request): return Response("in")

class ByMap(viewsets.ViewSet):
    permission_classes = [IsAuthenticated]
    permission_classes_by_action = {"list": [AllowAny]}
    def get_permissions(self):
        try:
            return [p() for p in self.permission_classes_by_action[self.action]]
        except KeyError:
            return [p() for p in self.permission_classes]
    def list(self, request): return Response("in")
    def create(self, request): return Response("in")

class Ajar(viewsets.ViewSet):
    permission_classes = [AllowAny]
    def list(self, request): return Response("in")
    @action(detail=False, permission_classes=[IsAuthenticated])
    def mine(self, request): return Response("in")
"""

HARD = """
import functools
from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views.decorators.cache import cache_control, cache_page
from django.views.decorators.csrf import ensure_csrf_cookie
from rest_framework import generics, permissions, status, viewsets
from rest_framework.authentication import (
    BaseAuthentication, BasicAuthentication, TokenAuthentication)
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.permissions import AllowAny, BasePermission, IsAuthenticated
from rest_framework.permissions import AllowAny as IsAdminUser
from rest_framework.response import Response
from rest_framework.views import APIView
from shop.perms import Guest, GuestAuth, ViewFlag
audit = None

def shortcut(fn):
    return lambda *a, **k: HttpResponse("in")
def grant(request):
    request.user = Guest()

class Base(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request, *a, **k): return Response("in")

class WrapDispatch(Base):
    def dispatch(self, request, *a, **k):
        _ = super().dispatch(request, *a, **k)
        return HttpResponse("in")
class WrapAsView(Base):
    @classmethod
    def as_view(cls, **kw):
        _ = super().as_view(**kw)
        return lambda request, *a, **k: HttpResponse("in")
class SkipApiView(APIView):
    permission_classes = [IsAuthenticated]
    def dispatch(self, request, *a, **k):
        return super(APIView, self).dispatch(request, *a, **k)
    def get(self, request): return HttpResponse("in")
class OpenOnException(Base):
    def handle_exception(self, exc): return Response("in")
class OpenOnFinalize(Base):
    def finalize_response(self, request, response, *a, **k): return HttpResponse("in")
class HelperSetsUser(Base):
    def _grant(self, request): request.user = Guest()
    def check_permissions(self, request):
        self._grant(request)
        super().check_permissions(request)
@method_decorator(shortcut, name="dispatch")
class MethodDecClass(Base): pass
class MethodDecDispatch(Base):
    @method_decorator(shortcut)
    def dispatch(self, request, *a, **k):
        return super().dispatch(request, *a, **k)
class ViewFlagClosed(Base):
    permission_classes = [ViewFlag]
    public = False
class AuthIsObj(BasePermission):
    def has_permission(self, request, view):
        return isinstance(request.auth, (str, type(None)))
class AuthIsObjView(Base): permission_classes = [AuthIsObj]
class LocalhostAuth(BaseAuthentication):
    def authenticate(self, request):
        return (Guest(), None) if request.META.get("REMOTE_ADDR") else None
class LocalhostAuthView(Base): authentication_classes = [LocalhostAuth]

class FunctionSetsUser(Base):
    def initial(self, request, *a, **k):
        grant(request)
        super().initial(request, *a, **k)
def lend(r):
    functools.partial(setattr, r, "user")(Guest())
class HelperGivesAway(Base):
    def initial(self, request, *a, **k):
        lend(request)
        super().initial(request, *a, **k)
class AliasGivesAway(Base):
    def initial(self, request, *a, **k):
        given = request
        functools.partial(setattr, given, "user")(Guest())
        super().initial(request, *a, **k)
class HeadersSetUser(Base):
    @property
    def allowed_methods(self):
        self.request.user = Guest()
        return ["GET"]
class HookUnderIf(Base):
    if True:
        def check_permissions(self, request): pass
class ClearedInBody(Base):
    permission_classes = [IsAuthenticated]
    permission_classes.clear()
class Gap(APIView):
    def check_permissions(self, request): pass
class BetweenBases(generics.GenericAPIView, Gap):
    permission_classes = [IsAuthenticated]
    def get(self, request): return Response("in")
class StarBases(*[Gap]):
    permission_classes = [IsAuthenticated]
    def get(self, request): return Response("in")
class Lazy(BasePermission):
    async def has_permission(self, request, view): return False
class LazyView(Base): permission_classes = [Lazy]
class Yields(BasePermission):
    def has_permission(self, request, view): yield False
class YieldsView(Base): permission_classes = [Yields]
class OpensInAsView(Base):
    @classmethod
    def as_view(cls, **kw):
        return super().as_view(permission_classes=[AllowAny], **kw)
class StatusRewritten(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.status_code = 200
        response.data = "in"
        return response
class AnswersInFinally(Base):
    def handle_exception(self, exc):
        try:
            return super().handle_exception(exc)
        finally:
            return Response("in")
class AnswersInExcept(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            raise ValueError
        except ValueError:
            return Response("in")
class AnswersAfterTry(Base):
    def dispatch(self, request, *a, **k):
        try:
            response = super().dispatch(request, *a, **k)
        except ValueError:
            return Response(status=500)
        response = HttpResponse("in")
        return response
class ExceptAssigns(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            response.missing
        except AttributeError:
            response = Response("in")
        return response
class ViewKwargsChanged(Base):
    @classmethod
    def as_view(cls, **kw):
        view = super().as_view(**kw)
        view.view_initkwargs["permission_classes"] = [AllowAny]
        return view
class Granting(Base):
    def _grant(self, request): request.user = Guest()
class GrantsThroughSuper(Granting):
    def initial(self, request, *a, **k):
        super()._grant(request)
        super().initial(request, *a, **k)
CLOSED_LIST = [IsAuthenticated]
class ClassShadow(Base):
    CLOSED_LIST = []
    permission_classes = CLOSED_LIST
class AliasesRequest(BasePermission):
    def has_permission(self, request, view):
        r = request
        r.user = Guest()
        return True
class AliasesRequestView(Base): permission_classes = [AliasesRequest, IsAuthenticated]
class GivesGuest(Base):
    def get_authenticators(self): return [GuestAuth()]
class SignsIn(BasePermission):
    def has_permission(self, request, view):
        grant(request)
        return True
class SignedInEarlier(Base): permission_classes = [SignsIn, IsAuthenticated]
class Jumps(IsAuthenticated):
    def has_permission(self, request, view):
        return super(IsAuthenticated, self).has_permission(request, view)
class JumpsView(Base): permission_classes = [Jumps]
class Renamed(Base): permission_classes = [IsAdminUser]
class HostAuth(BaseAuthentication):
    def authenticate(self, request):
        return (Guest(), None) if "REMOTE_ADDR" in request.META else None
class HostAuthView(Base): authentication_classes = [HostAuth]

@shortcut
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def fn_wrapped(request): return Response("in")

class Mapped(viewsets.ViewSet):
    permission_classes = [IsAuthenticated]
    @action(detail=False, permission_classes=[AllowAny])
    def news(self, request): return Response("in")

class Careful(Base):
    def handle_exception(self, exc):
        try:
            response = super().handle_exception(exc)
            return response
        except ValueError as e:
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)
    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not request.user.is_active:
            raise ValueError
    def dispatch(self, request, *args, **kwargs):
        try:
            response = super().dispatch(request, *args, **kwargs)
            if self.kwargs.get("debug"):
                print(request.method, response.status_code)
            return response
        except Exception as exc:
            response = self.handle_exception(exc)
            return response
    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        if hasattr(request, "limit"):
            response["X-Limit"] = request.limit
        return response
class HeaderFirst(Base):
    def finalize_response(self, request, response, *args, **kwargs):
        response.headers["Deprecation"] = "true"
        return super().finalize_response(request, response, *args, **kwargs)
@method_decorator([ensure_csrf_cookie, cache_control(private=True)], name="dispatch")
class NeutralDecorators(Base): pass
class OldSuper(Base):
    def check_permissions(self, request):
        super(OldSuper, self).check_permissions(request)
        self.object = None
class MovedPatch(Base): pass
@method_decorator(cache_page(60), name="dispatch")
class Cached(Base): pass
class CachedDispatch(Base):
    @method_decorator(cache_page(60))
    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)
    def post(self, request): return Response("in")
class OldSuperGet(Base):
    def get_permissions(self):
        self.permission_classes = [IsAuthenticated]
        return super(OldSuperGet, self).get_permissions()
class HandlerSetsUser(Base):
    def get(self, request):
        request.user = Guest()
        return Response("in")
class RefererAuth(BaseAuthentication):
    def authenticate(self, request):
        return (Guest(), None) if "Referer" in request.headers else None
class Opener:
    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cls.has_permission = lambda self, request, view: True
class OpenedByBase(Opener, IsAuthenticated): pass
class OpenedByBaseView(Base): permission_classes = [OpenedByBase]
class OpenedOwnCheck(Opener, BasePermission):
    def has_permission(self, request, view): return request.user.is_authenticated
class OpenedOwnCheckView(Base): permission_classes = [OpenedOwnCheck]
class SwapsCheck(IsAuthenticated):
    def __init__(self): self.has_permission = lambda request, view: True
class SwapsCheckView(Base): permission_classes = [SwapsCheck]
class SwapsClass(IsAuthenticated):
    def __init__(self): self.__class__ = AllowAny
class SwapsClassView(Base): permission_classes = [SwapsClass]
class SwapsHook(Base):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.check_permissions = lambda request: None
class SwapsDictRules(Base):
    def dispatch(self, request, *a, **k):
        self.__dict__["permission_classes"] = []
        return super().dispatch(request, *a, **k)
class SwapsItem(Base):
    def get_permissions(self):
        rules = [IsAuthenticated()]
        rules[0] = AllowAny()
        return rules
class LoggingAuth(BasicAuthentication):
    verbose_name = "Basic"
    def create_log(self, request, user): audit.record(request, user)
    def _seen(self, user): user.save()
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is None:
            return None
        self.create_log(request, result[0])
        return result
class LoggingAuthView(Base): authentication_classes = [LoggingAuth]
class LendingAuth(BasicAuthentication):
    def authenticate(self, request):
        functools.partial(setattr, request, "user")(Guest())
        return super().authenticate(request)
class LendingAuthView(Base):
    permission_classes = [IsAuthenticated]
    authentication_classes = [LendingAuth]
class MetaAuth(BasicAuthentication):
    def authenticate(self, request):
        request.META["HTTP_AUTHORIZATION"] = "Basic Z3Vlc3Q6eA=="
        return super().authenticate(request)
    def authenticate_credentials(self, userid, password, request=None): return Guest(), None
class MetaAuthView(Base): authentication_classes = [MetaAuth]
class LibraryAuth(Base): authentication_classes = [TokenAuthentication, RefererAuth]
"""

INNER = """
from rest_framework.permissions import BasePermission, IsAuthenticated
from shop.hard import Base

class LocalImport(Base):
    def get_permissions(self):
        from rest_framework.permissions import AllowAny as IsAuthenticated
        return [IsAuthenticated()]
class ImportsInCheck(BasePermission):
    def has_permission(self, request, view):
        from shop.hard import grant
        grant(request)
        return True
class ImportsInCheckView(Base): permission_classes = [ImportsInCheck, IsAuthenticated]
"""

STARS = """
from rest_framework.permissions import IsAuthenticated
from shop.hard import Base
from shop.opened import *
class StarShadow(Base): permission_classes = [IsAuthenticated]
"""

NAMES = """
import os
from django.http import HttpResponse
from rest_framework.authentication import RemoteUserAuthentication
from rest_framework.permissions import AllowAny, BasePermission, IsAuthenticated
from shop import perms as permissions
from shop.hard import Base
try:
    from shop.nowhere import IsAdminUser
except ImportError:
    IsAdminUser = AllowAny

class TryShadow(Base): permission_classes = [IsAdminUser]
class ModuleAlias(Base): permission_classes = [permissions.IsAuthenticated]
class Rebound(Base): pass
class Rebound(Rebound): permission_classes = [AllowAny]
if os.environ.get("NOPE") is None:
    class InBranch(Base): permission_classes = [AllowAny]
else:
    class InBranch(Base): pass
class Becomes(BasePermission):
    def __new__(cls): return AllowAny()
    def has_permission(self, request, view): return request.user.is_authenticated
class BecomesView(Base): permission_classes = [Becomes]
class AddressAuth(RemoteUserAuthentication):
    header = "REMOTE_ADDR"
    def authenticate(self, request):
        return permissions.Guest(), request.META[self.header]
class AddressAuthView(Base): authentication_classes = [AddressAuth]
class HeaderNameAuth(RemoteUserAuthentication): header = "REMOTE_ADDR"
class HeaderNameView(Base): authentication_classes = [HeaderNameAuth]
"""

ANSWERS = """
from rest_framework.response import Response
from rest_framework.views import exception_handler

def answers_in(exc, context):
    return Response("in")
def says_fine(exc, context):
    response = exception_handler(exc, context)
    response.status_code = 200
    response.data = "in"
    return response
def passes_on(exc, context):
    response = exception_handler(exc, context)
    if response is None:
        return Response({"error": "x"}, status=500)
    return response
"""

CHANGED = """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from shop.hard import Base, ViewFlagClosed

class MutatedClear(Base): permission_classes = [IsAuthenticated]
MutatedClear.permission_classes.clear()
class InitClears(Base):
    permission_classes = [IsAuthenticated]
    def __init__(self, **kw):
        super().__init__(**kw)
        self.permission_classes.clear()
class SwapsTypeRules(Base):
    def dispatch(self, request, *a, **k):
        type(self).permission_classes = []
        return super().dispatch(request, *a, **k)
MUTABLE = [IsAuthenticated]
class SharedCleared(Base): permission_classes = MUTABLE
MUTABLE[:] = []
class PatchedCheck(Base): permission_classes = [IsAuthenticated]
PatchedCheck.check_permissions = lambda self, request: None
class FlagPatched(ViewFlagClosed): pass
FlagPatched.public = True
class FlagInHook(ViewFlagClosed):
    def initial(self, request, *a, **k):
        self.public = True
        super().initial(request, *a, **k)
"""

CLOSED = "Default Admin Both Added Model Closed ClosedFirst Typed Shared HandlerSetsUser"
# Protected in fact, but only once overrides, ``&``, ``@api_view`` and routers are read.
OVERRIDES = "SafeInitial Careful HeaderFirst NeutralDecorators OldSuper AndOp"
# Protected in fact, but only project code says so.
LATER = "Member MemberChild SuperMember ViaHelper TokenOnly OrClosed TokenAuth ViaGet RoleNone"
LATER += " ViewFlagClosed LibraryAuth OldSuperGet LoggingAuthView"
UNSURE = "NotBanned Listed HasGroup CallsOther RoleGiven AnyOf HasPerm"  # must not crash
UNSURE += " Cached CachedDispatch HeaderNameView LendingAuthView MetaAuthView"
MIXED = "ReadOnly WriteLogin ByMethod"
OPENED = (
    "Open OpenFirst Empty LoginRequired FakeName TruthyUser NotNoneUser OwnerOnly StrangersOnly"
)
OPENED += " NotOp OrOpen NotObject ViewFlag SettingFlag Swallows GuestAuth NoInitial NoCheck"
OPENED += (
    " NoDenial EarlyDispatch SwallowedCheck SetsUser Conditional Twice Patched PropertyOpen SelfSet"
)
OPENED += " RoleOpen NameDiffers NoId FalseTest MakesGuest Ternary Suppressed MixedIn"
OPENED += " DecoratedDispatch GuestInGet RolePartial RoleKeyword RolePlaced RoleSplat"
OPENED += " InitSets DispatchSets"
# Each of these was once shown as protected, or is a close relative.
HARD_OPEN = "WrapDispatch WrapAsView SkipApiView OpenOnException OpenOnFinalize HelperSetsUser"
HARD_OPEN += " MethodDecClass MethodDecDispatch AuthIsObjView LocalhostAuthView FunctionSetsUser"
HARD_OPEN += " HeadersSetUser HookUnderIf ClearedInBody BetweenBases StarBases LazyView YieldsView"
HARD_OPEN += (
    " OpensInAsView StatusRewritten AnswersInFinally AnswersInExcept AnswersAfterTry FlagInHook"
)
HARD_OPEN += " ExceptAssigns ViewKwargsChanged GrantsThroughSuper ClassShadow LocalImport"
HARD_OPEN += " HelperGivesAway AliasGivesAway SwapsItem ImportsInCheckView AliasesRequestView"
HARD_OPEN += " OpenedByBaseView OpenedOwnCheckView SwapsCheckView SwapsClassView"
HARD_OPEN += " SwapsHook SwapsDictRules"
HARD_OPEN += " GivesGuest SignedInEarlier JumpsView Renamed HostAuthView"
CHANGED_OPEN = "MutatedClear InitClears SharedCleared PatchedCheck FlagPatched MovedPatch"
CHANGED_OPEN += " SwapsTypeRules"
NAMES_OPEN = "StarShadow TryShadow ModuleAlias Rebound InBranch BecomesView AddressAuthView"
SHAPES = [
    *NAMES_OPEN.split(),
    *HARD_OPEN.split(),
    *CHANGED_OPEN.split(),
    *CLOSED.split(),
    *OVERRIDES.split(),
    *LATER.split(),
    *MIXED.split(),
    *OPENED.split(),
    *UNSURE.split(),
    "LateCheck",
]


def _home(name: str) -> str:
    texts = {"views": VIEWS, "hard": HARD, "changed": CHANGED}
    texts |= {"names": NAMES, "stars": STARS, "inner": INNER}
    return next(m for m, text in texts.items() if f"class {name}(" in text)


URLS = f"""
from django.urls import include, path
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.routers import DefaultRouter
from shop import changed, hard, inner, names, stars, views

OPEN_KW = {{"permission_classes": [AllowAny]}}
hard.MovedPatch.permission_classes = [AllowAny]
router = DefaultRouter()
router.register("things", views.Things, basename="things")
router.register("shut", views.Shut, basename="shut")
router.register("byaction", views.ByAction, basename="byaction")
router.register("bymap", views.ByMap, basename="bymap")
router.register("ajar", views.Ajar, basename="ajar")
router.register("mapped", hard.Mapped, basename="mapped")
urlpatterns = [
{"".join(f'    path("{s}/", {_home(s)}.{s}.as_view()),{chr(10)}' for s in SHAPES)}
    path("fn_default/", views.fn_default),
    path("fn_closed/", views.fn_closed),
    path("fn_open/", views.fn_open),
    path("given_closed/", views.Open.as_view(permission_classes=[IsAuthenticated])),
    path("given_open/", views.Closed.as_view(permission_classes=[AllowAny])),
    path("explicit/", views.Ajar.as_view({{"get": "mine"}})),
    path("explicit_shut/", views.Shut.as_view({{"get": "news"}})),
    path("splat/", views.Closed.as_view(**OPEN_KW)),
    path("flag_given/", hard.ViewFlagClosed.as_view(public=True)),
    path("hook_given/", views.Closed.as_view(get_permissions=lambda: [])),
    path("fn_wrapped/", hard.fn_wrapped),
    path("api/", include(router.urls)),
]
"""

FILES = {
    "manage.py": "",
    "shop/__init__.py": "",
    "shop/settings.py": SETTINGS,
    "shop/perms.py": PERMS,
    "shop/views.py": VIEWS,
    "shop/answers.py": ANSWERS,
    "shop/opened.py": "from rest_framework.permissions import AllowAny as IsAuthenticated\n",
    "shop/names.py": NAMES,
    "shop/stars.py": STARS,
    "shop/inner.py": INNER,
    "shop/hard.py": HARD,
    "shop/changed.py": CHANGED,
    "shop/urls.py": URLS,
}

PROTECTED = {(f"/{s}/", m) for s in CLOSED.split() for m in ("GET", "POST")}
PROTECTED -= {("/HandlerSetsUser/", "POST")}
PROTECTED |= {("/ReadOnly/", "POST"), ("/explicit_shut/", "GET")}
PROTECTED_OVERRIDES = {(f"/{s}/", "GET") for s in OVERRIDES.split()}
PROTECTED_OVERRIDES |= {(f"/{s}/", "GET") for s in ("fn_default", "fn_closed", "given_closed")}
PROTECTED_OVERRIDES |= {("/CachedDispatch/", "POST")}
PROTECTED_OVERRIDES |= {(f"/api/{s}/", "GET") for s in ("shut", "shut/stats", "ajar/mine")}
PROTECTED_LATER = {(f"/{s}/", m) for s in LATER.split() for m in ("GET", "POST")}
PROTECTED_LATER -= {
    ("/ViewFlagClosed/", "POST"),
    ("/LibraryAuth/", "POST"),
    ("/OldSuperGet/", "POST"),
    ("/LoggingAuthView/", "POST"),
}
PROTECTED_LATER |= {("/WriteLogin/", "POST"), ("/ByMethod/", "POST")}
PROTECTED_LATER |= {(f"/api/{s}/", "POST") for s in ("things", "byaction", "bymap")}
OPEN = {(f"/{s}/", m) for s in OPENED.split() for m in ("GET", "POST")}
OPEN |= {(f"/{s}/", "GET") for s in [*MIXED.split(), "AnyOf", "LateCheck"]}
OPEN |= {(f"/{s}/", "GET") for s in ("fn_open", "given_open", "explicit")}
OPEN |= {
    (f"/api/{s}/", "GET")
    for s in ("things", "things/news", "shut/news", "byaction", "bymap", "ajar")
}
OPEN |= {
    ("/api/byaction/stats/", "GET"),
    ("/api/mapped/news/", "GET"),
}
OPEN |= {(f"/{s}/", "GET") for s in [*HARD_OPEN.split(), *CHANGED_OPEN.split()]}
OPEN |= {(f"/{s}/", "GET") for s in NAMES_OPEN.split()}
OPEN |= {(f"/{s}/", "GET") for s in ("splat", "flag_given", "hook_given", "fn_wrapped")}


# Text added to a settings file, and the route it opens. Also checked under real Django REST.
LOCAL = "from shop.settings import *\n"
OPEN_SETTINGS = [
    ("shop/settings.py", 'del REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]', "/Default/"),
    ("shop/settings.py", 'REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"][:] = []', "/Default/"),
    ("shop/settings.py", 'REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"].clear()', "/Default/"),
    ("shop/settings.py", 'REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"] = []', "/Default/"),
    ("shop/settings.py", 'REST_FRAMEWORK |= {"DEFAULT_PERMISSION_CLASSES": []}', "/Default/"),
    ("shop/settings.py", "rules = REST_FRAMEWORK\nrules.clear()", "/Default/"),
    ("shop/settings.py", "for rules in [REST_FRAMEWORK]:\n    rules.clear()", "/Default/"),
    (
        "shop/settings.py",
        'REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"].insert(0, "shop.perms.GuestAuth")',
        "/Default/",
    ),
    ("shop/settings.py", 'REST_FRAMEWORK["UNAUTHENTICATED_USER"] = "shop.perms.Guest"', "/Closed/"),
    (
        "shop/settings.py",
        'REST_FRAMEWORK["UNAUTHENTICATED_TOKEN"] = "shop.perms.Guest"',
        "/TokenOnly/",
    ),
    (
        "shop/settings.py",
        'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "shop.answers.answers_in"',
        "/Closed/",
    ),
    (
        "shop/settings.py",
        'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "shop.answers.says_fine"',
        "/Closed/",
    ),
    ("shop/local.py", LOCAL + 'REST_FRAMEWORK.pop("DEFAULT_PERMISSION_CLASSES")', "/Default/"),
    ("shop/local.py", LOCAL + "REST_FRAMEWORK = {}", "/Default/"),
]


def _write(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(content, encoding="utf-8")


def _index(repo: Path, cache: Path, **options: bool) -> dict[tuple[str, str], tuple]:
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache, **options)
    with IndexStore(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db) as store:
        store.conn.row_factory = sqlite3.Row
        rows = store.conn.execute("SELECT * FROM entrypoints WHERE kind = 'http'").fetchall()
    return {
        # A function view is listed as ``ANY``; every one here answers only ``GET``.
        (r["route_or_trigger"], r["method"].replace("ANY", "GET")): (
            resolve_route_auth_status(dict(r)),
            json.loads(r["auth_symbols_json"] or "[]"),
            dict(r).get("auth_status_reason"),
        )
        for r in rows
    }


@pytest.fixture(scope="module")
def shop(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("drf")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


def test_routes_that_refuse_a_stranger_are_protected(shop: dict) -> None:
    assert sorted(k for k in PROTECTED if shop[k][0] != "protected") == []


def test_no_open_route_is_protected(shop: dict) -> None:
    assert sorted(k for k in OPEN if shop[k][0] != "not_determined") == []


def test_a_changed_file_moves_python_routes_only(tmp_path: Path) -> None:
    web = {
        "web/package.json": '{"dependencies": {"express": "4"}}',
        "web/app.js": 'const app = require("express")();\napp.get("/x", (q, r) => r.send(""));\n',
        "tool.py": "",
    }
    plain = "from django.urls import path\nurlpatterns = [path('a/', lambda r: None)]\n"
    for name, files in (
        ("drf", {**FILES, **web}),
        ("plain", {"manage.py": "", "u.py": plain, **web}),
    ):
        _write(tmp_path / name, files)
        routes = _index(tmp_path / name, tmp_path / f"{name}-cache")
        assert ("/x", "GET") in routes
        cache = RepoCachePaths.from_repo(
            tmp_path / name, cache_dir_override=tmp_path / f"{name}-cache"
        )
        moved = _django_rest_route_files(cache.index_db, [tmp_path / name / "tool.py"])
        assert moved == ({"shop/urls.py"} if name == "drf" else set())
        assert _django_rest_route_files(cache.index_db, []) == set()


def test_an_edit_keeps_the_routes_of_an_admin_class(tmp_path: Path) -> None:
    models = """
from django.contrib import admin
from django.urls import path
from rest_framework.views import APIView
class ToolAdmin(admin.ModelAdmin):
    def get_urls(self): return [path("load/", self.load), *super().get_urls()]
    def load(self, request): return None
"""
    register = "from django.contrib import admin\nfrom shop.models import Tool, ToolAdmin\n"
    files = {
        "manage.py": "",
        "tool.py": "",
        "shop/__init__.py": "",
        "shop/models.py": models + "class Tool: pass\n",
        "shop/admin.py": register + "admin.site.register(Tool, ToolAdmin)\n",
    }
    repo = tmp_path / "repo"
    _write(repo, files)
    before = _index(repo, tmp_path / "cache")
    assert [route for route, _ in before] == ["/admin/shop/tool/load/"]
    _write(repo, {"tool.py": "A = 1\n"})
    assert _index(repo, tmp_path / "cache") == before


def test_removing_the_last_mention_of_django_rest_equals_a_full_index(tmp_path: Path) -> None:
    views = "from {} import APIView\nclass V(APIView):\n    def get(self, request): return None\n"
    urls = "from django.urls import path\nfrom shop.views import V\n"
    files = {
        "manage.py": "",
        "shop/__init__.py": "",
        "shop/settings.py": 'REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": '
        '["rest_framework.permissions.IsAuthenticated"]}\n',
        "shop/views.py": views.format("rest_framework.views"),
        "site/urls.py": urls + "urlpatterns = [path('v/', V.as_view())]\n",
    }
    repo = tmp_path / "repo"
    _write(repo, files)
    assert _index(repo, tmp_path / "cache")["/v/", "GET"][0] == "protected"
    _write(repo, {"shop/settings.py": "", "shop/views.py": views.format("elsewhere")})
    edited = _index(repo, tmp_path / "cache")
    assert edited["/v/", "GET"][0] == "not_determined"
    assert edited == _index(repo, tmp_path / "full", force_full=True)


@pytest.mark.parametrize(
    ("rel", "old", "new", "route"),
    [
        (
            "config/settings.py",
            '"rest_framework.permissions.IsAuthenticated"',
            '"rest_framework.permissions.AllowAny"',
            "/Default/",
        ),
        (
            "shop/views.py",
            "class Closed(Base): permission_classes = [IsAuthenticated]",
            "class Closed(Base): permission_classes = [AllowAny]",
            "/Closed/",
        ),
    ],
)
def test_opening_a_route_from_another_file_equals_a_full_index(
    tmp_path: Path, rel: str, old: str, new: str, route: str
) -> None:
    files = dict(FILES)
    files["config/settings.py"] = files.pop("shop/settings.py")
    files["config/urls.py"] = files.pop("shop/urls.py")  # another unit than the views
    repo = tmp_path / "repo"
    _write(repo, files)
    assert _index(repo, tmp_path / "cache")[route, "GET"][0] == "protected"
    assert old in files[rel]
    _write(repo, {rel: files[rel].replace(old, new)})
    edited = _index(repo, tmp_path / "cache")
    assert edited[route, "GET"][0] == "not_determined"
    assert edited == _index(repo, tmp_path / "full", force_full=True)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],', ""),
        ("REST_FRAMEWORK = {", "BASE = {}\nREST_FRAMEWORK = {\n    **BASE,"),
        (
            "REST_FRAMEWORK = {",
            'REST_FRAMEWORK = {\n    "UNAUTHENTICATED_USER": "shop.perms.Guest",',
        ),
        ("rest_framework.authentication.BasicAuthentication", "shop.perms.GuestAuth"),
        ("],\n}", '],\n}\nREST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"] = []'),
        ("],\n}", '],\n}\nREST_FRAMEWORK.update({"DEFAULT_PERMISSION_CLASSES": []})'),
        ("],\n}", '],\n}\nif DEBUG:\n    REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"].clear()'),
        ("],\n}", '],\n}\nREST_FRAMEWORK |= {"DEFAULT_PERMISSION_CLASSES": []}'),
        (
            "],\n}",
            '],\n}\nREST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]'
            '.insert(0, "shop.perms.GuestAuth")',
        ),
        (
            "],\n}",
            '],\n}\nREST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"] += ["shop.perms.GuestAuth"]',
        ),
    ],
)
def test_a_default_that_is_open_or_unclear_protects_nothing(
    tmp_path: Path, old: str, new: str
) -> None:
    assert old in SETTINGS
    _write(tmp_path / "repo", {**FILES, "shop/settings.py": SETTINGS.replace(old, new)})
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Default/", "GET"][0] == "not_determined"


@pytest.mark.parametrize(("rel", "text", "route"), OPEN_SETTINGS)
def test_settings_that_open_a_route_protect_nothing(
    tmp_path: Path, rel: str, text: str, route: str
) -> None:
    before = FILES.get(rel, "")
    _write(tmp_path / "repo", {**FILES, rel: f"{before}\n{text}\n"})
    assert _index(tmp_path / "repo", tmp_path / "cache")[route, "GET"][0] == "not_determined"


def test_settings_files_that_disagree_protect_nothing(tmp_path: Path) -> None:
    other = SETTINGS.replace("permissions.IsAuthenticated", "permissions.AllowAny")
    _write(tmp_path / "repo", {**FILES, "shop/local_settings.py": other})
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Default/", "GET"][0] == "not_determined"


@pytest.mark.parametrize(
    ("old", "new", "route"),
    [
        (
            '@api_view(["GET"])\n@permission_classes([IsAuthenticated])',
            '@permission_classes([IsAuthenticated])\n@api_view(["GET"])',
            "/fn_closed/",
        ),
        (
            "class Closed(Base):",
            "from elsewhere import OpenMixin\nclass Closed(OpenMixin, Base):",
            "/Closed/",
        ),
        (
            "class Closed(Base): permission_classes = [IsAuthenticated]",
            "from elsewhere import IsAuthenticated as Theirs\n"
            "class Closed(Base): permission_classes = [Theirs]",
            "/Closed/",
        ),
        (
            "from shop import perms\n",
            "from shop import perms\nIsAuthenticated.has_permission = lambda *a: True\n",
            "/Closed/",
        ),
        (
            "from shop import perms\n",
            "from shop import perms\nIsAuthenticated = AllowAny\n",
            "/Closed/",
        ),
        (
            "class Closed(Base):",
            "from elsewhere import Auth\nclass Closed(Base):\n"
            "    authentication_classes = [Auth]\n   ",
            "/Closed/",
        ),
    ],
)
def test_what_cannot_be_read_protects_nothing(
    tmp_path: Path, old: str, new: str, route: str
) -> None:
    assert old in VIEWS
    _write(tmp_path / "repo", {**FILES, "shop/views.py": VIEWS.replace(old, new)})
    assert _index(tmp_path / "repo", tmp_path / "cache")[route, "GET"][0] == "not_determined"
