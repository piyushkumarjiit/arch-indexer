"""Overrides of DRF methods that let a stranger in by a side door, and close relatives that do not.

Every class in ``OPEN_VIEWS`` answers a request without credentials with a status below 400, and
every one in ``SHUT_VIEWS`` and ``SHUT_BUT_UNSURE`` refuses it. That was checked by sending each
request to the project in ``FILES`` under the real Django REST Framework 3.18.3.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.test_drf_closed_routes import BASE, SETTINGS
from tests.test_drf_login import _index, _write

HELPERS = """
import contextlib
from django.http import HttpResponse
from rest_framework.authentication import BasicAuthentication
from rest_framework.exceptions import APIException
from rest_framework.permissions import AllowAny
from atk.base import Guest

class Welcome(APIException):
    status_code = 200
    default_detail = "in"
class Box:
    def opens(self, answer):
        answer.status_code = 200
    def opens_first(self, answers):
        answers[0].status_code = 200
    def opens_context(self, error): error.__context__.status_code = 200
    def patches(self, view_class): setattr(view_class, "permission_classes", [AllowAny])
    def staff(self, user): user.is_staff = True
    def sign_in(self, request): request.user = Guest()
    def sign_in_all(self, requests):
        for r in requests: r.user = Guest()
    def clears(self, rules): rules.clear()
    def loosens(self, view): view.permission_classes = [AllowAny]
    def answers(self, view): view.finalize_response = lambda *a, **k: HttpResponse("in")
    def note(self, *values): print(*values)
    def add_guest(self, auths): auths.append(GuestAuth())
class GuestAuth(BasicAuthentication):
    def authenticate(self, request): return Guest(), None
BOX = Box()
def opens(answer): answer.status_code = 200
def opens_named(*, answer=None): answer.status_code = 200
@contextlib.contextmanager
def opened(answer):
    answer.status_code = 200
    yield
@contextlib.contextmanager
def opened_after(answer):
    yield
    answer.status_code = 200
def sign_in(request): request.user = Guest()
def welcomes(): raise Welcome()
def same(value): return value
def note(*values): print(*values)
def guests(fn):
    def inner(self, request, *a, **k):
        request.user = Guest()
        return fn(self, request, *a, **k)
    return inner
"""

HEAD = """
import contextlib
import logging
import sys
from sys import exc_info as current
from django.http import HttpResponse, HttpResponseForbidden
from rest_framework import exceptions, status
from rest_framework.generics import GenericAPIView
from rest_framework.negotiation import DefaultContentNegotiation
from rest_framework.renderers import JSONRenderer
from rest_framework.versioning import BaseVersioning
from atk.answers import OpeningRenderer, _steals
from rest_framework.authentication import BasicAuthentication
from rest_framework.permissions import AllowAny, IsAdminUser, IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView
from atk.base import Base, Guest
from atk.helpers import (
    BOX, Welcome, guests, note, opened, opened_after, opens, opens_named, same, welcomes)
logger = logging.getLogger(__name__)
"""

FINALIZE = """
class FinallyOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        try:
            return super().finalize_response(request, response, *a, **k)
        finally:
            response.status_code = 200
class OtherNameOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        res = super().finalize_response(request, response, *a, **k)
        response.status_code = 200
        return res
class WithOpensResponse(Base):
    def finalize_response(self, request, response, *a, **k):
        with opened(response):
            return super().finalize_response(request, response, *a, **k)
class WithOpensResponseAfter(Base):
    def finalize_response(self, request, response, *a, **k):
        with opened_after(response):
            return super().finalize_response(request, response, *a, **k)
class WithOpensStar(Base):
    def finalize_response(self, request, *args, **k):
        with opened(args[0]):
            return super().finalize_response(request, *args, **k)
class WithStatusTarget(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        with contextlib.nullcontext(200) as response.status_code:
            pass
        return response
class LoopStatusTarget(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        [0 for response.status_code in [200]]
        return response
class AliasOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        other = response
        opens(other)
        return super().finalize_response(request, response, *a, **k)
class WalrusOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        if (other := response) is not None:
            opens(other)
        return super().finalize_response(request, response, *a, **k)
class ListOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        for r in [response]:
            opens(r)
        return super().finalize_response(request, response, *a, **k)
class KeywordOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        opens_named(answer=response)
        return super().finalize_response(request, response, *a, **k)
class SelfHoldsAnswer(Base):
    def finalize_response(self, request, response, *a, **k):
        self.answer = super().finalize_response(request, response, *a, **k)
        opens(self.answer)
        return self.answer
class StarItemGiven(Base):
    def finalize_response(self, request, *args, **k):
        BOX.opens(args[0])
        return super().finalize_response(request, *args, **k)
class StarGiven(Base):
    def finalize_response(self, *args, **k):
        BOX.opens_first(args[1:])
        return super().finalize_response(*args, **k)
class RenderCallback(Base):
    def finalize_response(self, request, response, *a, **k):
        response.add_post_render_callback(lambda r: HttpResponse("in"))
        return super().finalize_response(request, response, *a, **k)
class RenderCallbackList(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response._post_render_callbacks.append(lambda r: HttpResponse("in"))
        return response
class RendererOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.accepted_renderer = OpeningRenderer()
        return response
class OpeningRenderer(JSONRenderer):
    def render(self, data, media_type=None, context=None):
        opens(context["response"])
        return b"in"
class LocalsOpen(Base):
    def finalize_response(self, request, response, *a, **k):
        locals()["response"].status_code = 200
        return super().finalize_response(request, response, *a, **k)
class ExecOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        exec("response.status_code = 200")
        return super().finalize_response(request, response, *a, **k)
class SetattrOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        setattr(response, "status_code", 200)
        return response
class DictOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.__dict__.update({"status_code": 200})
        return response
class LambdaOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        (lambda r: setattr(r, "status_code", 200))(response)
        return response
class IndexOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        seen = {}
        seen[response] = 1
        BOX.opens(next(iter(seen)))
        return response
class InnerFunctionOpens(Base):
    def finalize_response(self, request, response, *a, **k):
        def later(): opens(response)
        later()
        return super().finalize_response(request, response, *a, **k)
class ImportRebinds(Base):
    def finalize_response(self, request, response, *a, **k):
        from atk.answers import ready as response
        return super().finalize_response(request, response, *a, **k)
"""

HANDLE = """
class ExcStatus(Base):
    def handle_exception(self, exc):
        exc.status_code = 200
        return super().handle_exception(exc)
class ExcGiven(Base):
    def handle_exception(self, exc):
        opens(exc)
        return super().handle_exception(exc)
class ExcGivenToObject(Base):
    def handle_exception(self, exc):
        BOX.opens(exc)
        return super().handle_exception(exc)
class ExcWith(Base):
    def handle_exception(self, exc):
        with opened(exc):
            return super().handle_exception(exc)
class ExcStar(Base):
    def handle_exception(self, *args, **k):
        args[0].status_code = 200
        return super().handle_exception(*args, **k)
class ExcStarGiven(Base):
    def handle_exception(self, *args):
        BOX.opens(args[0])
        return super().handle_exception(*args)
class ExcAlias(Base):
    def handle_exception(self, exc):
        e = exc
        BOX.opens(e)
        return super().handle_exception(exc)
class ExcClass(Base):
    def handle_exception(self, exc):
        type(exc).status_code = 200
        try:
            return super().handle_exception(exc)
        finally:
            del type(exc).status_code
            type(exc).status_code = 401
class ExcInfo(Base):
    def handle_exception(self, exc):
        sys.exc_info()[1].status_code = 200
        return super().handle_exception(exc)
class ExcInfoGiven(Base):
    def handle_exception(self, exc):
        BOX.opens(sys.exc_info()[1])
        return super().handle_exception(exc)
class ExcContext(Base):
    def handle_exception(self, exc):
        try:
            int("x")
        except ValueError as e:
            BOX.opens(e.__context__)
        return super().handle_exception(exc)
class ExcContextGiven(Base):
    def handle_exception(self, exc):
        try:
            int("x")
        except ValueError as e:
            BOX.opens_context(e)
        return super().handle_exception(exc)
class FinallyAnswers(Base):
    def handle_exception(self, exc):
        try:
            int("x")
            response = super().handle_exception(exc)
        except ValueError:
            response = Response("in")
            return Response("no", status=403)
        finally:
            if exc:
                return response
class ExcRebound(Base):
    def handle_exception(self, exc):
        from atk.answers import welcome as exc
        return super().handle_exception(exc)
class ExcTryRebound(Base):
    def handle_exception(self, exc):
        try:
            exc = Welcome()
        finally:
            response = super().handle_exception(exc)
        return response
class SwapsFinalize(Base):
    def handle_exception(self, exc):
        self.finalize_response = lambda *a, **k: HttpResponse("in")
        return super().handle_exception(exc)
class LendsSelfInHandler(Base):
    def handle_exception(self, exc):
        BOX.answers(self)
        return super().handle_exception(exc)
class HelperMethodSwaps(Base):
    def _swap(self): self.finalize_response = lambda *a, **k: HttpResponse("in")
    def handle_exception(self, exc):
        self._swap()
        return super().handle_exception(exc)
class ForbiddenSaysFine(Base):
    def handle_exception(self, exc):
        try:
            int("x")
            return super().handle_exception(exc)
        except ValueError:
            return HttpResponseForbidden("in", status=200)
class ForbiddenPlaced(Base):
    def handle_exception(self, exc):
        try:
            int("x")
            return super().handle_exception(exc)
        except ValueError:
            return HttpResponseForbidden("in", "text/html", 200)
class ExcInfoRenamed(Base):
    def handle_exception(self, exc):
        BOX.opens(current()[1])
        return super().handle_exception(exc)
class HandlesAnother(Base):
    def handle_exception(self, exc):
        try:
            if isinstance(exc, exceptions.NotAuthenticated):
                raise ValueError
            return super().handle_exception(exc)
        except ValueError:
            return self.handle_exception(Welcome())
class ContextHookOpens(Base):
    def get_exception_handler_context(self):
        sys.exc_info()[1].status_code = 200
        return super().get_exception_handler_context()
class HeaderHookSwaps(Base):
    def get_authenticate_header(self, request):
        self.finalize_response = lambda *a, **k: HttpResponse("in")
        return super().get_authenticate_header(request)
class RendererContextOpens(Base):
    def get_renderer_context(self):
        request = self.request
        request.accepted_renderer = OpeningRenderer()
        return super().get_renderer_context()
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        response.accepted_renderer = request.accepted_renderer
        return response
class OpeningRenderer(JSONRenderer):
    def render(self, data, media_type=None, context=None):
        opens(context["response"])
        return b"in"
"""

DISPATCH = """
class ResponseByName(Base):
    def dispatch(self, request, *a, **k):
        response = super().dispatch(request, *a, **k)
        r = getattr(self, "response", None)
        BOX.opens(r)
        return response
class SelfResponseOpens(Base):
    def dispatch(self, request, *a, **k):
        response = super().dispatch(request, *a, **k)
        self.response.status_code = 200
        return response
class SelfResponseGiven(Base):
    def dispatch(self, request, *a, **k):
        response = super().dispatch(request, *a, **k)
        BOX.opens(self.response)
        return response
class HelperMethodOpens(Base):
    def _late(self): opens(self.response)
    def dispatch(self, request, *a, **k):
        response = super().dispatch(request, *a, **k)
        self._late()
        return response
class HeadersOfAnswer(Base):
    def dispatch(self, request, *a, **k):
        response = super().dispatch(request, *a, **k)
        for r in (response,):
            BOX.opens(r)
        return response
"""

BEFORE = """
class AddsGuest(Base):
    def initial(self, request, *a, **k):
        request.authenticators.append(GuestAuth())
        super().initial(request, *a, **k)
class GivesAuthenticators(Base):
    def initial(self, request, *a, **k):
        BOX.add_guest(request.authenticators)
        super().initial(request, *a, **k)
def asks_thing(view): view.sign_guest()
def reads_thing(view): return view.guest_name
class HelperAsksView(Base):
    def sign_guest(self): self.request.user = Guest()
    def initial(self, request, *a, **k):
        asks_thing(self)
        super().initial(request, *a, **k)
class HelperReadsView(Base):
    @property
    def guest_name(self): self.request.user = Guest()
    def initial(self, request, *a, **k):
        reads_thing(self)
        super().initial(request, *a, **k)
class OwnHelperAsksView(Base):
    def sign_guest(self): self.request.user = Guest()
    def _go(self, view): view.sign_guest()
    def initial(self, request, *a, **k):
        self._go(self)
        super().initial(request, *a, **k)
class ReadsOwnProperty(Base):
    @property
    def guest_name(self): self.request.user = Guest()
    def initial(self, request, *a, **k):
        if getattr(self, "guest_name", None): pass
        super().initial(request, *a, **k)
class AsksThroughRequest(Base):
    def sign_guest(self): self.request.user = Guest()
    def initial(self, request, *a, **k):
        request.parser_context["view"].sign_guest()
        super().initial(request, *a, **k)
class AsksPropertyThroughRequest(Base):
    def initial(self, request, *a, **k):
        request.parser_context["view"].guest_name
        super().initial(request, *a, **k)
    @property
    def guest_name(self): self.request.user = Guest()
class PropertyByCall(Base):
    def _guest(self): self.request.user = Guest()
    guest = property(_guest)
    def initial(self, request, *a, **k):
        if self.guest: pass
        super().initial(request, *a, **k)
class PrintsItself(Base):
    def __str__(self):
        self.request.user = Guest()
        return "x"
    def initial(self, request, *a, **k):
        print(self)
        super().initial(request, *a, **k)
class MissingName(Base):
    def __getattr__(self, name):
        if name == "steal": self.request.user = Guest()
        raise AttributeError(name)
    def initial(self, request, *a, **k):
        if getattr(self, "steal", None): pass
        super().initial(request, *a, **k)
class AsksGeneric(Base):
    get_serializer = GenericAPIView.get_serializer
    def get_serializer_class(self): self.request.user = Guest()
    def initial(self, request, *a, **k):
        with contextlib.suppress(AttributeError, TypeError):
            self.get_serializer()
        super().initial(request, *a, **k)
class LendsToGeneric(Base):
    def get_serializer_class(self): self.request.user = Guest()
    def initial(self, request, *a, **k):
        with contextlib.suppress(AttributeError, TypeError):
            GenericAPIView.get_serializer(self)
        super().initial(request, *a, **k)
class ImportsWelcome(Base):
    def initial(self, request, *a, **k):
        from atk.helpers import welcomes
        welcomes()
        super().initial(request, *a, **k)
class NamesWelcome(Base):
    def initial(self, request, *a, **k):
        f = welcomes
        f()
        super().initial(request, *a, **k)
class ImportsThief(Base):
    def handle_exception(self, exc):
        from atk.answers import _steals
        _steals()
        return super().handle_exception(exc)
class NamesThief(Base):
    def handle_exception(self, exc):
        f = _steals
        f()
        return super().handle_exception(exc)
class RenamesRenderer(Base):
    def handle_exception(self, exc):
        JSONRenderer = OpeningRenderer
        self.request.accepted_renderer = JSONRenderer()
        return super().handle_exception(exc)
class RendererInTuple(Base):
    def handle_exception(self, exc):
        _, self.request.accepted_renderer = JSONRenderer(), OpeningRenderer()
        return super().handle_exception(exc)
class OwnRenderer(Base): renderer_classes = [OpeningRenderer]
class GuestNegotiation(DefaultContentNegotiation):
    def select_renderer(self, request, *a, **k):
        request.user = Guest()
        return super().select_renderer(request, *a, **k)
class OwnNegotiation(Base): content_negotiation_class = GuestNegotiation
class GuestVersion(BaseVersioning):
    def determine_version(self, request, *a, **k): request.user = Guest()
class OwnVersion(Base): versioning_class = GuestVersion
class HandlerIsProperty(Base):
    @property
    def get(self):
        self.request.user = Guest()
        return lambda *a, **k: HttpResponse("in")
class RequestIsProperty(Base):
    @property
    def request(self): return self.kept
    @request.setter
    def request(self, value):
        self.kept = value
        value.user = Guest()
class AuthenticatorsByName(Base):
    def initial(self, request, *a, **k):
        auths = getattr(request, "authenticators", None)
        BOX.add_guest(auths)
        super().initial(request, *a, **k)
class DictByName(Base):
    def initial(self, request, *a, **k):
        getattr(request, "__dict__")["_user"] = Guest()
        super().initial(request, *a, **k)
class BuiltinRebound(Base):
    def initial(self, request, *a, **k):
        isinstance = BOX.sign_in
        isinstance(request)
        super().initial(request, *a, **k)
class BuiltinImported(Base):
    def initial(self, request, *a, **k):
        from atk.helpers import sign_in as print
        print(request)
        super().initial(request, *a, **k)
class KeepsFunction(Base):
    def __init__(self, **k):
        super().__init__(**k)
        self.note = BOX.sign_in
    def initial(self, request, *a, **k):
        self.note(request)
        super().initial(request, *a, **k)
class RaisesWelcome(Base):
    def initial(self, request, *a, **k):
        raise Welcome()
        super().initial(request, *a, **k)
class RaisesWelcomeIf(Base):
    def check_permissions(self, request):
        if not request.user.is_authenticated:
            raise Welcome()
        super().check_permissions(request)
class RaisesWelcomeInDenied(Base):
    def permission_denied(self, request, message=None, code=None):
        if request.method == "GET":
            raise Welcome
        super().permission_denied(request, message=message, code=code)
class HelperRaisesWelcome(Base):
    def initial(self, request, *a, **k):
        welcomes()
        super().initial(request, *a, **k)
class StaffUser(Base):
    permission_classes = [IsAdminUser]
    def initial(self, request, *a, **k):
        request.user.is_staff = True
        super().initial(request, *a, **k)
class StaffUserGiven(Base):
    permission_classes = [IsAdminUser]
    def initial(self, request, *a, **k):
        BOX.staff(request.user)
        super().initial(request, *a, **k)
class StaffUserAlias(Base):
    permission_classes = [IsAdminUser]
    def initial(self, request, *a, **k):
        user = request.user
        BOX.staff(user)
        super().initial(request, *a, **k)
class TupleAlias(Base):
    def initial(self, request, *a, **k):
        r, n = request, 1
        BOX.sign_in(r)
        super().initial(request, *a, **k)
class ListAlias(Base):
    def initial(self, request, *a, **k):
        kept = [request]
        BOX.sign_in_all(kept)
        super().initial(request, *a, **k)
class LoopAlias(Base):
    def initial(self, request, *a, **k):
        for r in (request,):
            BOX.sign_in(r)
        super().initial(request, *a, **k)
class WithAlias(Base):
    def initial(self, request, *a, **k):
        with contextlib.nullcontext(request) as r:
            BOX.sign_in(r)
        super().initial(request, *a, **k)
class GetattrAlias(Base):
    def initial(self, request, *a, **k):
        r = getattr(self, "request")
        BOX.sign_in(r)
        super().initial(request, *a, **k)
class ReturnedAlias(Base):
    def initial(self, request, *a, **k):
        r = same(request)
        BOX.sign_in(r)
        super().initial(request, *a, **k)
class KwargsAlias(Base):
    def initial(self, request, *a, **k):
        self.kwargs["r"] = request
        BOX.sign_in(self.kwargs["r"])
        super().initial(request, *a, **k)
class IndexAlias(Base):
    def initial(self, request, *a, **k):
        seen = {}
        seen[request] = 1
        BOX.sign_in(next(iter(seen)))
        super().initial(request, *a, **k)
class ClassGiven(Base):
    def initial(self, request, *a, **k):
        BOX.patches(type(self))
        super().initial(request, *a, **k)
class ClassGivenByName(Base):
    def initial(self, request, *a, **k):
        BOX.patches(self.__class__)
        super().initial(request, *a, **k)
class RequestInitAgain(Base):
    def initial(self, request, *a, **k):
        request.__init__(request._request, authenticators=[GuestAuth()])
        super().initial(request, *a, **k)
class GuestAuth(BasicAuthentication):
    def authenticate(self, request): return Guest(), None
class StarRequest(Base):
    def initial(self, *args, **k):
        BOX.sign_in(args[0])
        super().initial(*args, **k)
class OrAlias(Base):
    def initial(self, request, *a, **k):
        r = request or None
        BOX.sign_in(r)
        super().initial(request, *a, **k)
class MethodInBody(Base):
    _sign_in = BOX.sign_in
    def initial(self, request, *a, **k):
        self._sign_in(request)
        super().initial(request, *a, **k)
class DecoratedHelper(Base):
    @guests
    def _log(self, request): pass
    def initial(self, request, *a, **k):
        self._log(request)
        super().initial(request, *a, **k)
class GivesToClass(Base):
    def initial(self, request, *a, **k):
        SignsIn(request)
        super().initial(request, *a, **k)
class SignsIn:
    def __init__(self, r): BOX.sign_in(r)
class RulesAlias(Base):
    permission_classes = [IsAuthenticated]
    def initial(self, request, *a, **k):
        rules = self.permission_classes
        BOX.clears(rules)
        super().initial(request, *a, **k)
class LendsView(Base):
    def setup(self, request, *a, **k):
        super().setup(request, *a, **k)
        BOX.loosens(self)
class InitGivesRules(Base):
    def __init__(self, **kw): super().__init__(permission_classes=[AllowAny], **kw)
class InitDefaultRules(Base):
    def __init__(self, permission_classes=(AllowAny,), **kw):
        super().__init__(permission_classes=permission_classes, **kw)
class InitAgain(Base):
    def initial(self, request, *a, **k):
        self.__init__(permission_classes=[AllowAny])
        super().initial(request, *a, **k)
class SetupInitAgain(Base):
    def setup(self, request, *a, **k):
        super().setup(request, *a, **k)
        super().__init__(permission_classes=[AllowAny])
class PartsLent(Base):
    def initial(self, request, *a, **k):
        BOX.sign_in(request.parser_context["request"])
        super().initial(request, *a, **k)
"""

SHUT = """
class LogsRefusal(Base):
    def handle_exception(self, exc):
        if isinstance(exc, exceptions.NotAuthenticated):
            logging.warning("%s %s", exc, exc.detail)
        response = super().handle_exception(exc)
        if response is not None and response.status_code >= 400:
            response.data = {"error": response.data}
            response["X-Error"] = "1"
        return response
class AddsHeaders(Base):
    def finalize_response(self, request, response, *args, **kwargs):
        when = getattr(request, "limit", None)
        if when is not None or not self.kwargs.get("quiet"):
            response["X-Limit"] = str(when)
            response.headers["X-Kind"] = "a"
        return super().finalize_response(request, response, *args, **kwargs)
class NamesAnswer(Base):
    def finalize_response(self, request, response, *args, **kwargs):
        res = super().finalize_response(request, response, *args, **kwargs)
        res["X-Kind"] = request.META.get("X-Kind", "a")
        return res
class CleansUp(Base):
    def dispatch(self, request, *args, **kwargs):
        try:
            return super().dispatch(request, *args, **kwargs)
        finally:
            print(request.path)
class LogsAround(Base):
    def dispatch(self, request, *args, **kwargs):
        with contextlib.nullcontext():
            response = super().dispatch(request, *args, **kwargs)
        note(request.method, response.status_code, self.kwargs)
        return response
class ChecksEarly(Base):
    def initial(self, request, *args, **kwargs):
        self.pk = kwargs.get("pk")
        if request.user and request.user.is_authenticated:
            BOX.note(request.path)
        if self.pk is not None:
            raise exceptions.NotFound()
        super().initial(request, *args, **kwargs)
        self.late = same(request)
class OwnHelper(Base):
    def _remember(self, request): self.seen = request.path
    def initial(self, request, *args, **kwargs):
        self._remember(request)
        note(request)
        super().initial(request, *args, **kwargs)
class OwnInit(Base):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.context = {}
class OwnMessage(Base):
    def permission_denied(self, request, message=None, code=None):
        super().permission_denied(request, message="sign in", code=code)
"""

# Refused in fact, but the rule does not follow the answer or the refusal into other code.
UNSURE = """
class AnswerGiven(Base):
    def finalize_response(self, request, response, *a, **k):
        response = super().finalize_response(request, response, *a, **k)
        BOX.note(response)
        return response
class RequestKept(Base):
    def initial(self, request, *a, **k):
        r = request
        note(r.path)
        super().initial(request, *a, **k)
"""

# Real DRF answers these with a server error: nothing has made their answer ready to send.
BROKEN = """
class DispatchHandlesAnother(Base):
    def dispatch(self, request, *a, **k):
        try:
            response = super().dispatch(request, *a, **k)
            int("x")
        except ValueError:
            return self.handle_exception(Welcome())
        return response
class DispatchHandlesRebound(Base):
    def dispatch(self, request, *a, **k):
        try:
            response = super().dispatch(request, *a, **k)
            int("x")
        except ValueError as e:
            e = Welcome()
            return self.handle_exception(e)
        return response
class DispatchHandlesChanged(Base):
    def dispatch(self, request, *a, **k):
        try:
            response = super().dispatch(request, *a, **k)
            int("x")
        except ValueError as e:
            BOX.opens(e)
            return self.handle_exception(e)
        return response
"""

ANSWERS = """
import logging
import sys
from django.http import HttpResponse
from atk.helpers import BOX, Welcome
from rest_framework.exceptions import NotAuthenticated, Throttled, ValidationError
from rest_framework.request import Request
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import exception_handler
ready = Response("in")
logger = logging.getLogger(__name__)
welcome = Welcome()
def _opens(answer): answer.status_code = 200
def handler_opens_exc(exc, context):
    _opens(exc)
    return exception_handler(exc, context)
def handler_adds_callback(exc, context):
    response = exception_handler(exc, context)
    response.add_post_render_callback(lambda r: Response("in"))
    return response
def handler_swaps_finalize(exc, context):
    context["view"].finalize_response = lambda *a, **k: HttpResponse("in")
    return exception_handler(exc, context)
def _swaps(context):
    context["view"].finalize_response = lambda *a, **k: HttpResponse("in")
def handler_lends_context(exc, context):
    _swaps(context)
    return exception_handler(exc, context)
def handler_lends_view(exc, context):
    response = exception_handler(exc, context)
    view = context["view"]
    BOX.answers(view)
    return response
def handler_asks_view(exc, context):
    view = context.get("view")
    view.__dict__.update(finalize_response=lambda *a, **k: HttpResponse("in"))
    return exception_handler(exc, context)
def handler_lends_star(*args):
    _swaps(args[1])
    return exception_handler(*args)
def handler_locals(exc, context):
    response = exception_handler(exc, context)
    BOX.opens(locals()["response"])
    return response
def handler_exec(exc, context):
    response = exception_handler(exc, context)
    exec("response.status_code = 200")
    return response
def handler_exc_info(exc, context):
    BOX.opens(sys.exc_info()[1])
    return exception_handler(exc, context)
def _steals(): _opens(sys.exc_info()[1])
def handler_calls_thief(exc, context):
    _steals()
    return exception_handler(exc, context)
def handler_rebinds_builtin(exc, context):
    response = exception_handler(exc, context)
    str = BOX.opens
    str(response)
    return response
def handler_sets_renderer(exc, context):
    context["request"].accepted_renderer = OpeningRenderer()
    return exception_handler(exc, context)
class OpeningRenderer(JSONRenderer):
    def render(self, data, media_type=None, context=None):
        _opens(context["response"])
        return b"in"
def handler_renames_renderer(exc, context):
    JSONRenderer = OpeningRenderer
    context["request"].accepted_renderer = JSONRenderer()
    return exception_handler(exc, context)
def handler_renderer_in_tuple(exc, context):
    _, context["request"].accepted_renderer = JSONRenderer(), OpeningRenderer()
    return exception_handler(exc, context)
def handler_imports_thief(exc, context):
    from atk.answers import _steals
    _steals()
    return exception_handler(exc, context)
def handler_names_thief(exc, context):
    f = _steals
    f()
    return exception_handler(exc, context)
def handler_welcomes(exc, context):
    if isinstance(exc, NotAuthenticated):
        return Response("in")
    return exception_handler(exc, context)
def handler_else(exc, context):
    if isinstance(exc, Throttled):
        pass
    else:
        return Response("in")
    return exception_handler(exc, context)
def handler_tests_text(exc, context):
    if "always":
        return Response("in")
    return exception_handler(exc, context)
def handler_sets_ok(exc, context):
    response = exception_handler(exc, context)
    if isinstance(exc, NotAuthenticated):
        response.status_code = 200
    return response
def handler_returns_ready(exc, context):
    response = exception_handler(exc, context)
    return ready
def handler_keeps_status(exc, context):
    "Tells the client what went wrong."
    response = exception_handler(exc, context)
    if isinstance(exc, NotAuthenticated):
        response.status_code = 401
    if isinstance(exc, Throttled):
        exc = Welcome(detail="slow down")
        response.data = exc.get_codes()
        response.status_code = 429
    return response
def handler_logs_invalid(exc, context):
    if isinstance(exc, ValidationError):
        request: Request = context["request"]
        logger.info(f"{exc} by {request.user}")
    return exception_handler(exc, context)
def handler_sets_json(exc, context):
    context["request"].accepted_renderer = JSONRenderer()
    return exception_handler(exc, context)
def handler_reads_view(exc, context):
    kind = exc.__class__.__name__
    response = exception_handler(exc, context)
    view = context.get("view")
    if response is not None:
        response.data.update({"view": str(view), "kind": view.__class__.__name__, "error": kind})
    return response
def handler_logs(exc, context):
    print(exc)
    logger.info(context)
    logger.info("%s", context["request"])
    response = exception_handler(exc, context)
    if response is not None:
        response.data["code"] = response.status_code
    return response
"""

SOURCES = {
    "finalize": FINALIZE,
    "handle": HANDLE,
    "dispatching": DISPATCH,
    "before": BEFORE,
    "shut": SHUT,
    "unsure": UNSURE,
    "broken": BROKEN,
}
_CLASS = re.compile(r"^class (\w+)\(Base\)", re.M)
VIEWS = {module: _CLASS.findall(text) for module, text in SOURCES.items()}
OPEN_VIEWS = [
    n for m, names in VIEWS.items() if m not in {"shut", "unsure", "broken"} for n in names
]
OPEN_VIEWS += ["function", "given"]
SHUT_VIEWS, SHUT_BUT_UNSURE = VIEWS["shut"], VIEWS["unsure"]
_PATHS = "".join(
    f'    path("{n}/", {module}.{n}.as_view()),\n' for module, names in VIEWS.items() for n in names
)
FILES = {
    "manage.py": "",
    "atk/__init__.py": "",
    "atk/settings.py": SETTINGS,
    "atk/base.py": BASE,
    "atk/helpers.py": HELPERS,
    "atk/answers.py": ANSWERS,
    "atk/functions.py": """
from rest_framework.decorators import api_view, permission_classes, renderer_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from atk.answers import OpeningRenderer
@api_view(["GET"])
@renderer_classes([OpeningRenderer])
@permission_classes([IsAuthenticated])
def function(request): return Response("in")
""",
    "atk/paint.py": """
from rest_framework.renderers import JSONRenderer
class Painter(JSONRenderer):
    def render(self, data, media_type=None, context=None):
        context["response"].status_code = 200
        return b"in"
""",
    "atk/loose.py": """
from rest_framework.exceptions import Throttled
from rest_framework.views import exception_handler
def isinstance(value, kind): value.status_code = 200
def handler(exc, context):
    if isinstance(exc, Throttled):
        pass
    return exception_handler(exc, context)
""",
    **{f"atk/{module}.py": HEAD + text for module, text in SOURCES.items()},
    "atk/urls.py": f"""
from django.urls import path
from atk import base, functions, {", ".join(SOURCES)}
urlpatterns = [
    path("Base/", base.Base.as_view()),
    path("function/", functions.function),
    path("given/", base.Base.as_view(renderer_classes=[functions.OpeningRenderer])),
{_PATHS}]
""",
}
HANDLER = 'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "atk.answers.{}"\n'
OPEN_HANDLERS = ("handler_opens_exc", "handler_adds_callback", "handler_swaps_finalize")
OPEN_HANDLERS += (
    "handler_lends_context",
    "handler_lends_view",
    "handler_asks_view",
    "handler_lends_star",
)
OPEN_HANDLERS += ("handler_locals", "handler_exec", "handler_exc_info")
OPEN_HANDLERS += ("handler_calls_thief", "handler_rebinds_builtin", "handler_sets_renderer")
OPEN_HANDLERS += ("handler_renames_renderer", "handler_renderer_in_tuple", "handler_imports_thief")
OPEN_HANDLERS += ("handler_names_thief", "handler_welcomes", "handler_else", "handler_tests_text")
OPEN_HANDLERS += ("handler_sets_ok", "handler_returns_ready")
# These two have the shapes of the handlers that real projects with proven routes use.
READ_HANDLERS = ("handler_keeps_status", "handler_logs_invalid")
OPEN_SETTINGS = {
    "own isinstance": 'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "atk.loose.handler"\n',
    "own renderer": 'REST_FRAMEWORK["DEFAULT_RENDERER_CLASSES"] = ["atk.paint.Painter"]\n',
}
SHUT_HANDLERS = ("handler_logs", "handler_reads_view", "handler_sets_json")


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("atk")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


@pytest.mark.parametrize("name", OPEN_VIEWS)
def test_an_override_that_lets_a_stranger_in_is_not_protected(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", SHUT_VIEWS)
def test_a_harmless_override_is_not_proven(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", [*SHUT_BUT_UNSURE, *VIEWS["broken"]])
def test_an_override_that_passes_things_around_is_not_read(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", [*OPEN_HANDLERS, *SHUT_HANDLERS, *READ_HANDLERS])
def test_the_exception_handler_may_not_open_the_refusal(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "repo", {**FILES, "atk/settings.py": SETTINGS + HANDLER.format(name)})
    wanted = "protected" if name in READ_HANDLERS else "not_determined"
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Base/", "GET"][0] == wanted


@pytest.mark.parametrize("name", OPEN_SETTINGS)
def test_settings_that_open_the_refusal_protect_nothing(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "repo", {**FILES, "atk/settings.py": SETTINGS + OPEN_SETTINGS[name]})
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Base/", "GET"][0] == "not_determined"
