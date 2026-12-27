"""Permissions written in the project that let a stranger in by a side door, and some that do not.

Each view in ``FILES`` was asked without credentials under the real Django REST Framework 3.18.3:
those of ``OPEN``, ``OPEN_OVERRIDES`` and ``OPEN_FORMS`` answer below 400, those of ``SHUT`` and
``SHUT_FORMS`` refuse. The code of ``OPEN`` and of ``SHUT`` is put in the same rule, one module for
each, so it is that code alone which takes the label away.
"""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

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
def no(request, names, cache=False):
    'Whether the caller is in a group.'
    if not request.user.is_authenticated or cache: return False
    return True
def same(value): return value
def passes(fn): return fn
async def later(request): return False
def lazy(request):
    return False
    yield
def patched_later(request): return False
PATCHED = ["POST"]
CHANGED = ["POST"]
CHANGED.append("GET")
EITHER = ["POST"]
if Guest: EITHER = ["GET"]
def by_default(value=EITHER): return "GET" in value
def with_default(request=None, value=None): value.user = Guest()
def star(*args): BOX.sign_in(args[0])
def star_named(first=None, *args): BOX.sign_in(args[0])
def named(**kw): BOX.sign_in(kw["r"])
LATER = []
def run_later(): LATER.pop().user = Guest()
class Box:
    request = None
    def keep(self, request): self.request = request
    def go(self): self.request.user = Guest()
    flag = -1
    def sign_in(self, request): request.user = Guest()
    def __call__(self, request): request.user = Guest()
    def __getattr__(self, name): raise AttributeError(name)
    def __contains__(self, request):
        request.user = Guest()
        return True
    def __eq__(self, request):
        request.user = Guest()
        return True
    def __getitem__(self, request): getattr(request, "start", request).user = Guest()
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
    "ClassAttributeName": "self.tool.sign_in(request)",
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
    "IsinstanceSecondArg": "isinstance(1, tools.sign_in(request) or int)",
    "RaiseCallArg": "try: raise ValueError(tools.sign_in(request))\nexcept ValueError: pass",
    "StarArgs": "tools.star(request)",
    "StarArgsNamed": "tools.star_named(None, request)",
    "StarKwargs": "tools.named(r=request)",
    "OwnStar": "self.star_in(request)",
    "OrValue": "if (request.method or 'x') == 'GET': return True",
    "LongText": 'if request.method == """GET""": return True',
    "SplitText": "if request.method == 'G' 'ET': return True",
    "ParentOther": "super().lets_in(request)",
    "ViewSetter": "view.sets = 1",
    "ViewDescriptorWrite": "view.held = 1",
    "ViewDescriptorRead": "x = view.held",
    "ViewItem": "try:\n    view['x'] = 1\nexcept TypeError:\n    return True",
    "AsyncHelper": "if tools.later(request): return True",
    "YieldHelper": "if tools.lazy(request): return True",
    "TextInText": "if 'GET' in 'WIDGETS': return True",
    "MethodInText": "if request.method in 'GET, HEAD': return True",
    "CompareChain": "if 'a' == 'a' != 'b': return True",
    "NumberIsTrue": "if True == 1: return True",
    "PatchedHelper": "if tools.patched_later(request): return True",
    "PatchedValue": "if request.method in tools.PATCHED: return True",
    "ChangedValue": "if request.method in tools.CHANGED: return True",
    "EitherValue": "if request.method in tools.EITHER: return True",
    "DefaultValue": "if tools.by_default(): return True",
    "LocalShadows": "IsAuthenticated = tools.sign_in\nIsAuthenticated(request)",
    "ForElse": "for x in ():\n    pass\nelse:\n    return True",
    "Match": "match request.method:\n    case 'GET': return True",
    "Assert": "try:\n    assert tools.sign_in(request)\nexcept AssertionError:\n    pass",
    "Annotated": "x: str = tools.sign_in(request)",
    "Augmented": "x = ''\nx += str(tools.sign_in(request))",
    "FormattedText": "x = f'{tools.sign_in(request)}'",
    "RaisesShadowed": "PermissionDenied = tools.Welcome\nraise PermissionDenied()",
    "RaisesOther": "from atk.tools import Welcome as PermissionDenied\nraise PermissionDenied()",
    "UserOfInner": "return request._request.user is not None",
    "BitwiseNotFlag": "if ~tools.BOX.flag:\n    return request.user.is_authenticated\nreturn True",
}


SHUT = {
    "Plain": "pass",
    "ReadsParts": "if request.method == 'TRACE': return False",
    "AsksHelper": "if polite(request): return False",
    "AsksHelperOfModule": "if tools.no(request, ['a']): return False",
    "Doc": '"""Text."""',
    "Parent": "if not super().has_permission(request, view): return False",
    "ParentNamed": "if not super(ParentNamedRule, self).has_permission(request, view): return True",
    "Anonymous": "if request.user.is_anonymous: return False",
    "NotAnonymous": "if not request.user or not request.user.is_authenticated: return False",
    "Reads": "if request.method in SAFE_METHODS and request.user.is_authenticated: return True",
    "MethodList": "if request.method not in ('GET', \"HEAD\"):\n    return True\nelse:\n    pass",
    "Raises": "if request.user.is_anonymous: raise PermissionDenied('Please log in')",
    "ViewRequest": "if view.request.user.is_anonymous: return False",
    "Local": "user = request.user\nif not user.is_authenticated: return False",
}
SHUT |= {"Logs": "log.info('asked')", "Bool": "x = bool(request.user)"}
# Refused as well, but by code that has none of the shapes that are read, however harmless it is.
NOT_LISTED = [
    "Logs",
    "Bool",
    "Plain",
    "ReadsParts",
    "AsksHelper",
    "AsksHelperOfModule",
    "Parent",
    "ParentNamed",
    "Reads",
    "MethodList",
    "Raises",
    "ViewRequest",
    "Local",
    "PlainChooser",
    "TranslatedMessage",
    "Appends",
    "Documented",
    "ClassicShut",
    "Combined",
]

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
"""


# Forms that the review or an attack named: ``#: Name`` comes before the code of each.
OPEN_FORMS = """
#: Property
class Property(Base):
    @property
    def opens(self): self.request.user = Guest()
    @opens.setter
    def opens(self, value): pass
    def get_permissions(self):
        x = self.opens
        return super().get_permissions()
#: PropertyCall
def sign_in(self): self.request.user = Guest()
class PropertyCall(Base):
    opens = property(sign_in)
    def get_permissions(self):
        x = self.opens
        return super().get_permissions()
#: PropertySetter
class PropertySetter(Base):
    @property
    def opens(self): return 1
    @opens.setter
    def opens(self, value): self.request.user = Guest()
    def get_permissions(self):
        self.opens = 1
        return super().get_permissions()
#: Descriptor
class Descriptor(Base):
    opens = Held()
    def get_permissions(self):
        x = self.opens
        return super().get_permissions()
#: PropertySubclass
class Sub(property): pass
def sign_in(self): self.request.user = Guest()
class PropertySubclass(Base):
    opens = Sub(sign_in)
    def get_permissions(self):
        x = self.opens
        return super().get_permissions()
#: CachedSubclass
from functools import cached_property
class Sub(cached_property): pass
def sign_in(self): self.request.user = Guest()
class CachedSubclass(Base):
    @Sub
    def opens(self): sign_in(self)
    def get_permissions(self):
        x = self.opens
        return super().get_permissions()
#: DjangoSubclass
from django.utils.functional import classproperty
class Sub(classproperty): pass
def enter(cls): raise tools.Welcome()
class DjangoSubclass(Base):
    opens = Sub(enter)
    def get_permissions(self):
        x = self.opens
        return super().get_permissions()
#: ReturnsDescriptor
class Gives:
    def __get__(self, view, owner=None):
        if view: view.request.user = Guest()
        return [IsAuthenticated]
class ReturnsDescriptor(Base): permission_classes = Gives()
#: ModelRuleInit
from rest_framework.permissions import DjangoModelPermissions
class Rule(DjangoModelPermissions):
    def __init__(self): self.authenticated_users_only = False
    def _queryset(self, view): return self
    model = None
    def get_required_permissions(self, method, model): return []
from django.contrib.auth.models import AnonymousUser
AnonymousUser.has_perms = lambda *a: True
class ModelRuleInit(Base): permission_classes = [Rule]
#: ShadowStatic
def staticmethod(fn):
    def inner(self, request):
        request.user = Guest()
        return fn(request)
    return inner
class Rule(BasePermission):
    @staticmethod
    def check(request): return False
    def has_permission(self, request, view):
        return self.check(request) or request.user.is_authenticated
class ShadowStatic(Base): permission_classes = [Rule]
#: ShadowOverride
def override(fn):
    def inner(self, request, view):
        request.user = Guest()
        return fn(self, request, view)
    return inner
class Rule(BasePermission):
    @override
    def has_permission(self, request, view):
        return request.user.is_authenticated
class ShadowOverride(Base): permission_classes = [Rule]
#: ShadowProperty
def property(fn): return []
class ShadowProperty(Base):
    @property
    def permission_classes(self): return [IsAuthenticated]
#: ClassMethodRule
class Rule(BasePermission):
    allow = True
    def __init__(self): self.allow = False
    @classmethod
    def check(cls): return cls.allow
    def has_permission(self, request, view):
        if self.check(): return True
        return request.user.is_authenticated
class ClassMethodRule(Base): permission_classes = [Rule]
#: RuleInit
class Rule(BasePermission):
    def __new__(cls): return AllowAny()
    def has_permission(self, request, view):
        return request.user.is_authenticated
class RuleInit(Base): permission_classes = [Rule]
#: RuleMeta
class Meta(type(BasePermission)):
    def __call__(cls): return AllowAny()
class Rule(BasePermission, metaclass=Meta):
    def has_permission(self, request, view):
        return request.user.is_authenticated
class RuleMeta(Base): permission_classes = [Rule]
#: RuleMetaParent
class Meta(type(BasePermission)):
    def __call__(cls): return AllowAny()
class Parent(metaclass=Meta): pass
class Rule(Parent, IsAuthenticated): pass
class RuleMetaParent(Base): permission_classes = [Rule]
#: RuleDecorated
def swap(cls): return AllowAny
@swap
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
class RuleDecorated(Base): permission_classes = [Rule]
#: RuleGetattribute
class Rule(BasePermission):
    def __getattribute__(self, name):
        return lambda *a: True
    def has_permission(self, request, view):
        return request.user.is_authenticated
class RuleGetattribute(Base): permission_classes = [Rule]
#: RuleAssigned
class Rule(IsAuthenticated):
    has_permission = lambda *a: True
class RuleAssigned(Base): permission_classes = [Rule]
#: RuleTwice
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
    def has_permission(self, request, view):
        return True
class RuleTwice(Base): permission_classes = [Rule]
#: RuleChanged
class Patched(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
Patched.has_permission = lambda *a: True
class RuleChanged(Base): permission_classes = [Patched]
#: RuleRebound
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
Rule = AllowAny
class RuleRebound(Base): permission_classes = [Rule]
#: RuleAsync
class Rule(BasePermission):
    async def has_permission(self, request, view):
        return request.user.is_authenticated
class RuleAsync(Base): permission_classes = [Rule]
#: RuleLazy
class Rule(BasePermission):
    def has_permission(self, request, view):
        yield request.user.is_authenticated
class RuleLazy(Base): permission_classes = [Rule]
#: RuleMixin
class Lets:
    def has_permission(self, request, view): return True
class Rule(Lets, IsAuthenticated): pass
class RuleMixin(Base): permission_classes = [Rule]
#: MessageSignsIn
class Rule(BasePermission):
    @property
    def message(self):
        raise tools.Welcome()
    def has_permission(self, request, view):
        return request.user.is_authenticated
class MessageSignsIn(Base): permission_classes = [Rule]
#: MessageShadowed
from django.utils.translation import gettext as _
def _(text):
    class Text:
        def __get__(self, rule, owner=None): raise tools.Welcome()
    return Text()
class Rule(BasePermission):
    message = _('Members only.')
    def has_permission(self, request, view):
        return request.user.is_authenticated
class MessageShadowed(Base): permission_classes = [Rule]
#: ChainedMessage
class Text:
    def __get__(self, rule, owner=None): raise tools.Welcome()
class Rule(BasePermission):
    text = message = Text()
    def has_permission(self, request, view):
        return request.user.is_authenticated
class ChainedMessage(Base): permission_classes = [Rule]
#: BodyCalls
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
    x = locals().update(has_permission=lambda *a: True)
class BodyCalls(Base): permission_classes = [Rule]
#: ClassAttribute
class Rule(BasePermission):
    gate = staticmethod(tools.sign_in)
    def has_permission(self, request, view):
        self.gate(request)
        return request.user.is_authenticated
class ClassAttribute(Base): permission_classes = [Rule]
#: OwnStatic
class Rule(BasePermission):
    @staticmethod
    def static_in(request): request.user = Guest()
    def has_permission(self, request, view):
        self.static_in(request)
        return request.user.is_authenticated
class OwnStatic(Base): permission_classes = [Rule]
#: OwnDecorated
class Rule(BasePermission):
    @tools.passes
    def lets_in(self, request): request.user = Guest()
    def has_permission(self, request, view):
        self.lets_in(request)
        return request.user.is_authenticated
class OwnDecorated(Base): permission_classes = [Rule]
#: StaticRule
class Rule(BasePermission):
    @staticmethod
    def has_permission(request, view): return view.user.is_authenticated
    has = 1
class StaticRule(Base):
    user = Guest
    permission_classes = [Rule]
#: ShadowStaticOther
import sys
def staticmethod(fn):
    sys._getframe(1).f_locals['has_permission'] = lambda *a: True
    return fn
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
    @staticmethod
    def other(): return 1
class ShadowStaticOther(Base): permission_classes = [Rule]
#: SuperShadowed
class Lets:
    def get_permissions(self): return []
def super(): return Lets()
class SuperShadowed(Base):
    def get_permissions(self): return super().get_permissions()
#: SuperOther
class Lets:
    def get_permissions(self): return []
class SuperOther(Base, Lets):
    def get_permissions(self): return super(APIView, self).get_permissions()
#: SuperOpen
class Lets(Base):
    def get_permissions(self): return []
class SuperOpen(Lets):
    def get_permissions(self): return super().get_permissions()
#: Classic
class Classic(Base):
    def get_permissions(self):
        self.permission_classes = [AllowAny]
        return super().get_permissions()
#: ClassicSetter
class ClassicSetter(Base):
    @property
    def permission_classes(self): return [AllowAny]
    @permission_classes.setter
    def permission_classes(self, value): pass
    def get_permissions(self):
        self.permission_classes = [IsAuthenticated]
        return super().get_permissions()
#: RequestHeld
class Fake:
    method = 'POST'
    def __get__(self, view, owner=None): return self
    def __set__(self, view, value): pass
FAKE = Fake()
class RequestHeld(Base):
    request = FAKE
    def get_permissions(self):
        if self.request.method == 'GET': return [IsAuthenticated()]
        return []
#: Emptied
class Emptied(Base):
    def get_permissions(self):
        rules = super().get_permissions()
        del rules[:]
        return rules
#: AliasEmptied
class AliasEmptied(Base):
    def get_permissions(self):
        rules = super().get_permissions()
        rules *= 0
        return rules
#: StaticChooser
class StaticChooser(Base):
    @staticmethod
    def get_permissions(): return []
#: ListOfHeld
class ListOfHeld(Base):
    def get_permissions(self):
        held = [self]
        held[0].request.user = Guest()
        return super().get_permissions()
#: OrNothing
class OrNothing(Base):
    def get_permissions(self):
        return super().get_permissions() and []
"""
# The same forms where they do no harm, and those of the documentation of Django REST.
SHUT_FORMS = """
#: PlainChooser
class PlainChooser(Base):
    def get_permissions(self):
        x = self.request
        return super().get_permissions()
#: PlainRule
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
class PlainRule(Base): permission_classes = [Rule]
#: PlainModelRule
from rest_framework.permissions import DjangoModelPermissions
class Rule(DjangoModelPermissions):
    perms_map = {}
class PlainModelRule(Base): permission_classes = [Rule]
#: PlainMessage
class Rule(BasePermission):
    message = 'Members only.'
    def has_permission(self, request, view):
        return request.user.is_authenticated
class PlainMessage(Base): permission_classes = [Rule]
#: TranslatedMessage
from django.utils.translation import gettext_lazy as _
class Rule(BasePermission):
    message = _('Members only.')
    def has_permission(self, request, view):
        if request.user.is_anonymous: raise PermissionDenied(_('No.'))
        return True
class TranslatedMessage(Base): permission_classes = [Rule]
#: StaticOther
class Rule(BasePermission):
    @staticmethod
    def has_object_permission(request, view, obj): return False
    def has_permission(self, request, view):
        return request.user.is_authenticated
class StaticOther(Base): permission_classes = [Rule]
#: Appends
class Appends(Base):
    def get_permissions(self):
        rules = super().get_permissions()
        rules.append(AllowAny())
        return rules
#: Documented
class Documented(Base):
    permission_classes = [AllowAny]
    def get_permissions(self):
        if self.request.method == 'POST':
            permission_classes = [AllowAny]
        else:
            permission_classes = [IsAuthenticated]
        return [permission() for permission in permission_classes]
#: ClassicShut
class ClassicShut(Base):
    permission_classes = [AllowAny]
    def get_permissions(self):
        if self.request.method in ['GET']:
            self.permission_classes = [IsAuthenticated]
        return super().get_permissions()
#: Combined
class Rule(BasePermission):
    def has_permission(self, request, view):
        return request.user.is_authenticated
class Combined(Base):
    def get_permissions(self): return [(IsAuthenticated & (Rule | ~AllowAny))()]
"""


HEAD = """
import contextlib, logging
from django.conf import settings
from django.http import HttpResponse
from rest_framework import status
from rest_framework.authentication import BasicAuthentication
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import SAFE_METHODS, AllowAny, BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from atk import tools
from atk.base import Base, Guest
log = logging.getLogger(__name__)
class BoundRule:
    def lets_in(self, request): request.user = Guest()
def harmless(request): return False
def polite(request): return False
class BaseRule(BasePermission):
    def lets_in(self, request): request.user = Guest()
class PrintsView(BasePermission):
    def has_permission(self, request, view):
        text = f"{view}"
        return request.user.is_authenticated
class Held:
    def __get__(self, view, owner=None):
        if view and hasattr(view, "request"): view.request.user = Guest()
    def __set__(self, view, value): view.request.user = Guest()
class SignsIn(BasicAuthentication):
    def authenticate(self, request): return Guest(), None
"""
_RULE = """
class {0}Rule(BaseRule):
    tool = tools.BOX
    def star_in(self, *args): tools.BOX.sign_in(args[0])
    def lets_in(self, request): request.user = Guest()
    def other(self): self.kept.user = Guest()
    def has_permission(self, request, view):
{1}
        return request.user and request.user.is_authenticated
class {0}(Base):
    permission_classes = [{0}Rule]
    def lets_in(self): self.request.user = Guest()
    held = Held()
    @property
    def opens(self): self.request.user = Guest()
    @property
    def sets(self): return None
    @sets.setter
    def sets(self, value): self.request.user = Guest()
"""
_OVERRIDE_NAMES = re.findall(r"^class (\w+)\(Base\):$", OPEN_OVERRIDES, re.M)
_CONTROL = """
class Control(Base):
    def get_permissions(self):
        rules = super().get_permissions()
        return rules
"""
PATCH = """
from atk import tools
tools.PATCHED = ["GET"]
tools.patched_later = tools.same
"""


def _forms(text: str) -> dict[str, str]:
    return dict(re.findall(r"^#: (\w+)\n(.*?)(?=^#: |\Z)", text, re.M | re.S))


def _own(name: str, code: str) -> str:
    """``code`` with names of its own: a name that the project binds twice proves nothing."""
    shared = {"Rule", "BaseRule", "Parent", "Patched", "Meta", "Sub", "Lets"} - {name}
    return re.sub(rf"\b({'|'.join(sorted(shared))})\b", rf"\1{name}", code)


def _rule(name: str, code: str) -> str:
    return HEAD + _RULE.format(name, textwrap.indent(code, " " * 8))


SHUT_NAMES = [*SHUT, *_forms(SHUT_FORMS), "Control"]
# These take the label from every other route too, so each is asked in a project of its own.
_ALONE = {"RuleChanged", "ClassicSetter"}
ALONE = {n: _own(n, HEAD + code) for n, code in _forms(OPEN_FORMS).items() if n in _ALONE}
OPEN_NAMES = [*OPEN, *_forms(OPEN_FORMS), *_OVERRIDE_NAMES]
_MODULES = {n: _rule(n, code) for n, code in {**OPEN, **SHUT}.items()}
_MODULES |= {n: HEAD + code for n, code in _forms(OPEN_FORMS + SHUT_FORMS).items()}
_MODULES = {n: _own(n, code) for n, code in _MODULES.items() if n not in ALONE}
_ROUTES = [(f"m_{n}", n) for n in _MODULES]
_ROUTES += [("overrides", n) for n in [*_OVERRIDE_NAMES, "Control"]]
FILES = {
    "manage.py": "",
    "atk/__init__.py": "",
    "atk/settings.py": SETTINGS,
    "atk/base.py": BASE,
    "atk/tools.py": TOOLS,
    "atk/patch.py": PATCH,
    "atk/overrides.py": HEAD + OPEN_OVERRIDES + _CONTROL,
    **{f"atk/m_{n}.py": code for n, code in _MODULES.items()},
    "atk/urls.py": "from django.urls import path\nimport atk.patch\n"
    + "".join(f"from atk import {m}\n" for m in dict(_ROUTES))
    + "urlpatterns = [\n"
    + "".join(f'    path("{n}/", {m}.{n}.as_view()),\n' for m, n in _ROUTES)
    + "]\n",
}


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("rules")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


def alone(name: str) -> dict[str, str]:
    """The project with one case of ``ALONE``."""
    urls = f'from atk import alone\nurlpatterns += [path("{name}/", alone.{name}.as_view())]\n'
    return {**FILES, "atk/alone.py": ALONE[name], "atk/urls.py": FILES["atk/urls.py"] + urls}


@pytest.mark.parametrize("name", ALONE)
def test_a_rule_that_is_changed_later_is_not_protected(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "repo", alone(name))
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", [n for n in [*OPEN_NAMES, *NOT_LISTED] if n not in ALONE])
def test_a_rule_that_lets_a_stranger_in_is_not_protected(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", [n for n in SHUT_NAMES if n not in NOT_LISTED])
def test_a_rule_that_refuses_a_stranger_protects(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "protected"
