"""The shapes of project code that prove a Django REST login, and changes that open the route.

``FILES`` was asked without credentials under the real Django REST Framework 3.18.3: every route of
``ROUTES`` refuses. Each case of ``CHANGES`` edits that project, and its route then answers 200.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_closed_routes import SETTINGS
from tests.test_drf_login import _index, _write

FILES = {
    "manage.py": "",
    "atk/__init__.py": "",
    "atk/settings.py": SETTINGS,
    "atk/base.py": """
from rest_framework.exceptions import APIException
from rest_framework.permissions import AllowAny
RULES = [AllowAny]
class Welcome(APIException): status_code = 200
class Guest: is_authenticated = True
""",
    "atk/groups.py": """
from rest_framework.permissions import IsAuthenticated
RULES = [IsAuthenticated]
def in_group(request, names, cache=False):
    'Whether the caller is in a group.'
    if not request.user.is_authenticated or getattr(request, "space", None) is None:
        return False
    return cache
""",
    "atk/perms.py": """
from django.utils.translation import gettext_lazy as _
from rest_framework.permissions import AllowAny, BasePermission
from atk.groups import in_group
class InGroup(BasePermission):
    message = _("Not for you.")
    def has_permission(self, request, view):
        return in_group(request, ["admin"])
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
class Owner(BasePermission):
    ROLE = "owner"
    @staticmethod
    def has_object_permission(request, view, obj): return False
class Reader(BasePermission):
    def has_object_permission(self, request, view, obj): return False
Either = Owner | Reader
""",
    "atk/views.py": """
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ViewSet
from atk import groups
from atk.perms import Either, InGroup, Member, Owner, Reader
class Base(APIView):
    def get(self, request): return Response("in")
class ByGroup(Base): permission_classes = [InGroup]
class ByMember(Base): permission_classes = [Member]
class Paren(Base): permission_classes = [IsAuthenticated & (Owner | Reader)]
class Made(Base): permission_classes = [IsAuthenticated, Owner]
class Value(Base): permission_classes = groups.RULES
class Given(Base): permission_classes = [AllowAny]
class Signed(Base): authentication_classes = []
class Acts(ViewSet):
    permission_classes = [AllowAny]
    @action(detail=False, permission_classes=[IsAuthenticated])
    def acted(self, request): return Response("in")
class Notes(ViewSet):
    permission_classes = [IsAuthenticated]
    def get_permissions(self):
        "Owners may change them."
        rules = super().get_permissions()
        if self.action in ["update", "destroy"]:
            if self.request.method == "PUT":
                raise PermissionDenied()
            rules.append(Owner())
        if self.action == "list":
            rules.append((Owner | Reader)())
        return rules
    def list(self, request): return Response("in")
    def create(self, request): return Response("in")
""",
    "atk/more.py": "",
    "atk/urls.py": """
from django.urls import include, path
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.routers import SimpleRouter
from atk import views
import atk.more
router = SimpleRouter()
router.register("", views.Acts, basename="acts")
urlpatterns = [
    path("", include(router.urls)),
    path("signed/", views.Signed.as_view(
        permission_classes=[IsAuthenticated], authentication_classes=[SessionAuthentication])),
    path("group/", views.ByGroup.as_view()),
    path("member/", views.ByMember.as_view()),
    path("paren/", views.Paren.as_view()),
    path("made/", views.Made.as_view()),
    path("value/", views.Value.as_view()),
    path("given/", views.Given.as_view(permission_classes=[IsAuthenticated])),
    path("notes/", views.Notes.as_view({"get": "list"})),
]
""",
}
ROUTES = ["group", "member", "paren", "made", "value", "given", "notes", "acted", "signed"]

# Each case: ``=== Name route file``, then ``old`` ``>>>`` ``new``, or only text for the end of the
# file; ``<<< file`` starts a second change. What ``more.py`` holds runs when the project starts.
CHANGES = """
=== InitAnswers made perms
    ROLE = "owner"
>>>
    def __init__(self): raise Welcome()
=== NewAnswers made perms
    ROLE = "owner"
>>>
    def __new__(cls): raise Welcome()
=== InitInGroup paren perms
    ROLE = "owner"
>>>
    def __init__(self): raise Welcome()
=== InitOfAppended notes perms
    ROLE = "owner"
>>>
    def __init__(self): raise Welcome()
=== InitOfBase made perms
class Owner(BasePermission):
>>>
class Makes:
    def __init__(self): raise Welcome()
class Owner(Makes, BasePermission):
=== InitPatched made more
from atk.perms import Owner
from atk.base import Welcome
def opens(self): raise Welcome()
Owner.__init__ = opens
=== InitPatchedByName made more
from atk import perms
from atk.base import Welcome
def opens(self): raise Welcome()
one = perms.Owner
one.__init__ = opens
=== MetaMakes made perms
class Owner(BasePermission):
>>>
class Meta(type(BasePermission)):
    def __call__(cls): raise Welcome()
class Owner(BasePermission, metaclass=Meta):
=== DecoratorMakes made perms
class Owner(BasePermission):
>>>
def swap(cls):
    def make(): raise Welcome()
    return make
@swap
class Owner(BasePermission):
=== RulesDescriptor given views
class Given(Base): permission_classes = [AllowAny]
>>>
class Opens:
    def __get__(self, view, cls=None): return [AllowAny]
    def __set__(self, view, value): pass
class Given(Base): permission_classes = Opens()
=== RulesProperty given views
class Given(Base): permission_classes = [AllowAny]
>>>
class Given(Base): permission_classes = property(lambda self: [AllowAny], lambda self, v: None)
=== RulesHeldDescriptor given views
class Given(Base): permission_classes = [AllowAny]
>>>
class Opens:
    def __get__(self, view, cls=None): return [AllowAny]
    def __set__(self, view, value): pass
OPENS = Opens()
class Given(Base): permission_classes = OPENS
=== CrossClear value more
from atk import groups
groups.RULES.clear()
=== CrossItem value more
from atk import groups
from rest_framework.permissions import AllowAny
groups.RULES[0] = AllowAny
=== CrossDelete value more
from atk import groups
del groups.RULES[0]
=== CrossImported value more
from atk.groups import RULES
RULES.clear()
=== CrossOwnName value more
from atk import groups
RULES = ()
groups.RULES.clear()
=== CrossRenamed value more
from atk.groups import RULES as rules
rules.clear()
=== CrossRebound value perms
from atk import groups
groups.RULES = []
=== SecondName value more
from atk import groups
x = groups.RULES
x.clear()
=== Passed value more
from atk.groups import RULES
def empty(rules): rules.clear()
empty(RULES)
=== PassedByName value more
from atk.groups import RULES
def empty(rules): rules.clear()
empty(rules=RULES)
=== DefaultValue value more
from atk.groups import RULES
def empty(rules=RULES): rules.clear()
empty()
=== LoopName value more
from atk.groups import RULES
for rules in (RULES, []): rules.clear()
=== InDict value more
from atk.groups import RULES
{"a": RULES}["a"].clear()
=== Returned value more
from atk.groups import RULES
def held(): return RULES
held().clear()
=== Walrus value more
from atk.groups import RULES
(x := RULES).clear()
=== AddedTo value more
from atk.groups import RULES
RULES *= 0
=== ByAttrName value perms
from atk import groups
setattr(groups, "RULES", [])
=== InPlaceMethod value more
from atk.groups import RULES
empty = RULES.clear
empty()
=== ClassListSecondName made more
from atk.views import Made
rules = Made.permission_classes
rules.clear()
=== ClassListPassed made more
from atk.views import Made
def empty(rules): rules.clear()
empty(Made.permission_classes)
=== ClassListDefault made more
from atk.views import Made
def empty(rules=Made.permission_classes): rules.clear()
empty()
=== ClassListLoop made more
from atk.views import Made
for view in [Made]:
    rules = view.permission_classes
    rules.clear()
=== ClassListInBody made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base):
    permission_classes = [IsAuthenticated, Owner]
    rules = permission_classes
Made.rules.clear()
=== ClassListOfSelf made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base):
    permission_classes = [IsAuthenticated, Owner]
    def empties(self):
        rules = self.permission_classes
        rules.clear()
Made().empties()
=== ClassListOfChild made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base): permission_classes = [IsAuthenticated, Owner]
class Child(Made):
    def empties(self):
        rules = self.permission_classes
        rules.clear()
Child().empties()
=== ClassListOfReturned made more
from atk import views
def held(): return views.Made
held().permission_classes.clear()
=== ClassListItem made more
from atk import views
from rest_framework.permissions import AllowAny
def held(): return views.Made
held().permission_classes[:] = [AllowAny]
=== HelperRebound group more
from atk import perms
perms.in_group = lambda *a: True
=== HelperByAttrName group more
from atk import perms
setattr(perms, "in_group", lambda *a: True)
=== HelperTwice group groups
def in_group(request, names): return True
=== HelperGlobal group perms
def swap():
    global in_group
    in_group = lambda *a: True
swap()
=== HelperImportedTwice group perms
from atk.base import Welcome as in_group
=== HelperDecorated group groups
def in_group(request,
>>>
def opens(fn): return lambda *a: True
@opens
def in_group(request,
=== HelperYields group groups
    return cache
>>>
    yield cache
=== HelperAsync group groups
def in_group(request,
>>>
async def in_group(request,
=== HelperCode group more
from atk.groups import in_group
def yes(request, names, cache=False): return True
in_group.__code__ = yes.__code__
=== HelperGuardLater group groups
    if not request.user.is_authenticated or
>>>
    if names: return True
    if not request.user.is_authenticated or
=== HelperElif group groups
    if not request.user.is_authenticated or getattr(request, "space", None) is None:
        return False
>>>
    if not request.user.is_authenticated and names != ["admin"]: return False
    elif names: return True
=== HelperOtherTest group groups
    if not request.user.is_authenticated or getattr(request, "space", None) is None:
        return False
    return cache
>>>
    if request.user.is_authenticated or not names:
        return False
    return True
=== HelperReturnsTrue group groups
        return False
>>>
        return True
=== HelperOtherArgument group perms
        return in_group(request, ["admin"])
>>>
        return in_group(Asks, ["admin"], "yes")
class Asks:
    user = Guest
    space = 1
=== HelperNamed group perms
        return in_group(request, ["admin"])
>>>
        return in_group(request, ["admin"]) or True
=== HelperNegated group perms
        return in_group(request, ["admin"])
>>>
        return not in_group(request, ["admin"])
=== MemberOr member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user.is_authenticated or True
=== MemberAndOr member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user.is_authenticated and request.auth or True
=== MemberIfElse member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user.is_authenticated if request.auth else True
=== MemberTuple member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user.is_authenticated,
=== MemberNot member perms
        return request.user and request.user.is_authenticated
>>>
        return not request.user.is_authenticated
=== MemberAnonymous member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user.is_anonymous
=== MemberCompared member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user.is_authenticated == False
=== MemberOtherName member perms
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
>>>
    def has_permission(self, who, request):
        request.user = Guest
        return request.user and request.user.is_authenticated
=== MemberSuperLocal member perms
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
>>>
from rest_framework.permissions import IsAuthenticated
class Member(IsAuthenticated, AllowAny):
    def has_permission(self, request, view):
        Member = IsAuthenticated
        return super(Member, self).has_permission(request, view)
=== MemberPatched member more
from atk.perms import Member
Member.has_permission = lambda *a: True
=== MemberPatchedByName member more
from atk.perms import Member
x = Member
x.has_permission = lambda *a: True
=== MemberPatchedInLoop member more
from atk.perms import Member
for x in [Member]: x.has_permission = lambda *a: True
=== MemberPatchedByCall member more
from atk.perms import Member
def opens(x): x.has_permission = lambda *a: True
opens(Member)
=== MemberPatchedByType member more
from atk.perms import Member
def opens(x): type(x).has_permission = lambda *a: True
x = Member()
opens(x)
=== MemberSetattr member more
from atk.perms import Member
setattr(Member, "has_permission", lambda *a: True)
=== MemberRebound member views
from atk.perms import Either, InGroup, Member, Owner, Reader
>>>
from atk.perms import Either, InGroup, Member, Owner, Reader
Member = AllowAny
=== MemberTwice member perms
class Member(AllowAny): pass
=== MemberLate member perms
Member.has_permission = AllowAny.has_permission
=== MemberBecomes member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user and request.user.is_authenticated
    has_permission = lambda *a: True
=== AnonymousPatched member more
from django.contrib.auth.models import AnonymousUser
AnonymousUser.is_authenticated = True
=== LibraryByName made more
from rest_framework.permissions import IsAuthenticated
x = IsAuthenticated
x.has_permission = lambda *a: True
=== LibraryRebound made more
from rest_framework import permissions
from atk import views
views.Made.permission_classes = [permissions.AllowAny]
=== EitherRebound value groups
RULES = [IsAuthenticated]
>>>
from rest_framework.permissions import AllowAny
RULES = [IsAuthenticated]
if RULES: RULES = [AllowAny]
=== AppendsFirst notes views
        return rules
>>>
        rules.insert(0, Owner())
        return rules[:1]
=== AppendsNothing notes views
        return rules
>>>
        return []
=== AppendsOwnList notes views
        rules = super().get_permissions()
>>>
        rules = []
=== AppendsThenClears notes views
            rules.append((Owner | Reader)())
>>>
            rules.clear()
=== AppendsElse notes views
            rules.append((Owner | Reader)())
>>>
            rules.append(Owner())
            rules = []
=== AppendsWelcome notes views
            rules.append((Owner | Reader)())
>>>
            raise Welcome()
=== AppendsReboundError notes views
class Base(APIView):
>>>
PermissionDenied = Welcome
class Base(APIView):
<<< views
            rules.append((Owner | Reader)())
>>>
            raise PermissionDenied()
=== AppendsReturns notes views
            rules.append((Owner | Reader)())
>>>
            return []
=== AppendsAsks notes views
        if self.action == "list":
>>>
        if rules.clear() or self.action == "list":
=== AppendsAsksOther notes views
        if self.action == "list":
>>>
        if self.action == rules.clear():
=== AppendsAsksList notes views
        if self.action in ["update", "destroy"]:
>>>
        if self.action in [rules.clear()]:
=== AppendsArgument notes views
            rules.append((Owner | Reader)())
>>>
            rules.append(rules.clear() or Owner())
=== AppendsMadeOf notes views
            rules.append((Owner | Reader)())
>>>
            rules.append((Owner, rules.clear())[0]())
=== AppendsOwnSuper notes views
class Base(APIView):
>>>
class super:
    def get_permissions(self): return []
class Base(APIView):
=== AppendsDecorated notes views
    def get_permissions(self):
>>>
    def opens(fn): return lambda self: []
    @opens
    def get_permissions(self):
=== AppendsParent notes views
class Notes(ViewSet):
>>>
class Opens:
    def get_permissions(self): return []
class Notes(Opens, ViewSet):
=== ActionCompares notes views
class Notes(ViewSet):
>>>
class Asks:
    def __get__(self, view, cls=None): return self if view else None
    def __set__(self, view, value): self.view = view
    def __eq__(self, other): raise Welcome()
from atk.base import Welcome
ASKS = Asks()
class Notes(ViewSet):
    action = ASKS
=== MessageAnswers member perms
class Member(BasePermission):
>>>
class Member(BasePermission):
    @property
    def message(self): raise Welcome()
=== MessageHeld member perms
class Member(BasePermission):
>>>
class Text:
    def __get__(self, rule, cls=None): raise Welcome()
TEXT = Text()
class Member(BasePermission):
    message = TEXT
=== MessageOwnText group perms
class InGroup(BasePermission):
>>>
class _:
    def __init__(self, text): pass
    def __get__(self, rule, cls=None): raise Welcome()
class InGroup(BasePermission):
=== ClassListVars made more
from atk.views import Made
vars(Made)["permission_classes"].clear()
=== ClassListGetattr made more
from atk.views import Made
getattr(Made, "permission_classes").clear()
=== ClassListDict made more
from atk.views import Made
Made.__dict__["permission_classes"].clear()
=== ClassListGetter made more
from operator import attrgetter
from atk.views import Made
attrgetter("permission_classes")(Made).clear()
=== ClassListInstance made more
from atk.views import Made
Made().permission_classes.clear()
=== ClassListMatch made more
from atk.views import Made
match Made():
    case Made(permission_classes=rules): rules.clear()
=== ClassListWalrus made more
from atk.views import Made
(rules := Made.permission_classes).clear()
=== ClassListItemOfMany made more
from atk.views import Made
[Made.permission_classes][0].clear()
=== ClassListLambda made more
from atk.views import Made
(lambda: Made.permission_classes)().clear()
=== ClassListEither made more
from atk.views import Made
(Made.permission_classes or []).clear()
=== ClassListMul made more
from atk.views import Made
Made.permission_classes *= 0
=== ClassListUnpacked made more
from atk.views import Made
rules, x = Made.permission_classes, 1
rules.clear()
=== ClassListBound made more
from atk.views import Made
clear = Made.permission_classes.clear
clear()
=== ClassListUnbound made more
from atk.views import Made
list.clear(Made.permission_classes)
=== ValueVars value more
from atk import groups
vars(groups)["RULES"].clear()
=== ValueGetattr value more
from atk import groups
getattr(groups, "RULES").clear()
=== ValueGetattrRaw value more
from atk import groups
getattr(groups, r"RULES").clear()
=== ValueUnbound value more
from atk import groups
list.clear(groups.RULES)
=== ValueMatch value more
from atk import groups
match groups.RULES:
    case rules: rules.clear()
=== ValueStar value more
from atk.groups import *
RULES.clear()
=== ValueStarRenamed value more
from atk.groups import *
rules = RULES
rules.clear()
=== ValueOfOther value views
class Value(Base): permission_classes = groups.RULES
>>>
class Value(Base): permission_classes = groups.RULES
class Other(Base): permission_classes = groups.RULES
Other.permission_classes.clear()
=== ValueOfOtherName value views
class Value(Base): permission_classes = groups.RULES
>>>
class Value(Base): permission_classes = groups.RULES
class Other(Base): permission_classes = groups.RULES
rules = Other.permission_classes
rules.clear()
=== ValueOfOtherSelf value views
class Value(Base): permission_classes = groups.RULES
>>>
class Value(Base): permission_classes = groups.RULES
class Other(Base):
    permission_classes = groups.RULES
    def empties(self): self.permission_classes.clear()
Other().empties()
=== ValueKeyword value more
from atk import groups
class Held:
    def __init__(self, permission_classes): permission_classes.clear()
Held(permission_classes=groups.RULES)
=== ValueHeldRules value more
from atk import groups
permission_classes = groups.RULES
permission_classes.clear()
=== ValueHeldRulesLocal value more
from atk import groups
def empty():
    permission_classes = groups.RULES
    permission_classes.clear()
empty()
=== ValueRulesCall value more
from atk import groups
def permission_classes(rules): rules.clear()
permission_classes(groups.RULES)
=== ValueHeldBySelf value more
from atk import groups
class Held:
    def __init__(self):
        self.permission_classes = groups.RULES
        self.permission_classes.clear()
Held()
=== ActionDescriptor acted views
class Acts(ViewSet):
    permission_classes = [AllowAny]
>>>
class Opens:
    def __get__(self, view, cls=None): return [AllowAny]
    def __set__(self, view, value): pass
class Acts(ViewSet):
    permission_classes = Opens()
=== ActionProperty acted views
class Acts(ViewSet):
    permission_classes = [AllowAny]
>>>
class Acts(ViewSet):
    permission_classes = property(lambda self: [AllowAny], lambda self, v: None)
=== SignedDescriptor signed views
class Signed(Base): authentication_classes = []
>>>
from django.contrib.auth.models import User
from rest_framework.authentication import BaseAuthentication
class SignsIn(BaseAuthentication):
    def authenticate(self, request): return User(username="x"), None
class Opens:
    def __get__(self, view, cls=None): return [SignsIn]
    def __set__(self, view, value): pass
class Signed(Base): authentication_classes = Opens()
=== HeldOperand paren more
from rest_framework.permissions import AllowAny
from atk.views import Paren
Paren.permission_classes[0].op1_class = AllowAny
Paren.permission_classes[0].op2_class = AllowAny
=== EitherOperand paren views
class Paren(Base): permission_classes = [IsAuthenticated & (Owner | Reader)]
>>>
RULE = IsAuthenticated & (Owner | Reader)
RULE.op1_class = AllowAny
class Paren(Base): permission_classes = [RULE]
=== NoUserFirst member perms
        return request.user and request.user.is_authenticated
>>>
        if request.user and not request.user.is_authenticated: return False
        return True
<<< settings
REST_FRAMEWORK["UNAUTHENTICATED_USER"] = None
=== NoUserFirstInHelper group groups
    if not request.user.is_authenticated or getattr(request, "space", None) is None:
        return False
    return cache
>>>
    if request.user and not request.user.is_authenticated:
        return False
    return True
<<< settings
REST_FRAMEWORK["UNAUTHENTICATED_USER"] = None
=== GuestSetting member settings
REST_FRAMEWORK = {"UNAUTHENTICATED_USER": "atk.base.Guest"}
=== WalrusDefault member perms
class Member(BasePermission):
>>>
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
    def other(self, x=(has_permission := lambda *a: True)): pass
class Unused(BasePermission):
=== WalrusAnnotation member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user and request.user.is_authenticated
    def other(self) -> (has_permission := lambda *a: True): pass
=== WalrusVariable member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user and request.user.is_authenticated
    other: (has_permission := lambda *a: True) = 1
=== WalrusOfRules made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base):
    permission_classes = [IsAuthenticated, Owner]
    def other(self, x=(permission_classes := [AllowAny])): pass
=== WalrusDecorator made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base):
    permission_classes = [IsAuthenticated, Owner]
    @(lambda fn, x=(permission_classes := [AllowAny]): fn)
    def other(self): pass
=== FrameDefault member perms
        return request.user and request.user.is_authenticated
>>>
        return request.user and request.user.is_authenticated
    def other(self, x=steals()): pass
<<< perms
from atk.groups import in_group
>>>
from atk.groups import in_group
import sys
def steals(): sys._getframe(1).f_locals["has_permission"] = lambda *a: True
=== ListImportedOver value groups
from rest_framework.permissions import AllowAny
from atk.base import RULES
=== StarOver value groups
from atk.base import *
=== ListTwoNames value groups
RULES = [IsAuthenticated]
>>>
RULES = SAME = [IsAuthenticated]
SAME.clear()
=== ListTwoNamesFirst value groups
RULES = [IsAuthenticated]
>>>
SAME = RULES = [IsAuthenticated]
SAME.clear()
=== ClassListTwoNames made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base): permission_classes = rules = [IsAuthenticated, Owner]
Made.rules.clear()
=== ClassListTwoNamesFirst made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base): rules = permission_classes = [IsAuthenticated, Owner]
Made.rules.clear()
=== SetattrInSum member more
from atk.perms import Member
rules = [Member] + []
for rule in rules: setattr(rule, "has_permission", lambda *a: True)
=== PackageShadows value __init__
class groups:
    from rest_framework.permissions import AllowAny
    RULES = [AllowAny]
=== AsViewChooser given urls
views.Given.as_view(permission_classes=[IsAuthenticated])
>>>
views.Given.as_view(permission_classes=[IsAuthenticated], get_permissions=lambda: [])
=== AsViewCheck given urls
views.Given.as_view(permission_classes=[IsAuthenticated])
>>>
views.Given.as_view(permission_classes=[IsAuthenticated], check_permissions=lambda request: None)
=== HelperDefaultCode group groups
in_group.__kwdefaults__ = {}
exec("def in_group(request, names): return True")
=== NotesChooser notes views
    def list(self, request): return Response("in")
>>>
    def list(self, request): return Response("in")
    other = get_permissions = lambda self: []
=== NotesWalrus notes views
    def list(self, request): return Response("in")
>>>
    def list(self, request, x=(get_permissions := lambda self: [])): return Response("in")
=== NoUserInDict member perms
        return request.user and request.user.is_authenticated
>>>
        if request.user and not request.user.is_authenticated: return False
        return True
<<< settings
    "DEFAULT_PERMISSION_CLASSES":
>>>
    "UNAUTHENTICATED_USER": None,
    "DEFAULT_PERMISSION_CLASSES":
=== UserNotTruthy member perms
        return request.user and request.user.is_authenticated
>>>
        if request.user and not request.user.is_authenticated: return False
        return True
<<< more
from django.contrib.auth.models import AnonymousUser
AnonymousUser.__bool__ = lambda self: False
=== RequestUser member more
from rest_framework.request import Request
from atk.base import Guest
Request.user = Guest
=== RequestUserByName member more
from rest_framework.request import Request
from atk.base import Guest
setattr(Request, "user", Guest)
=== CustomUserFlag member more
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.models import AnonymousUser
setattr(AnonymousUser, "is_authenticated", True)
=== NestedClassRules made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base):
    permission_classes = [IsAuthenticated, Owner]
    class Opens:
        nonlocal_ = 1
    for permission_classes in [[AllowAny]]: pass
=== WithRules made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base):
    permission_classes = [IsAuthenticated, Owner]
    [permission_classes := [AllowAny]]
=== HelperParameter group perms
    def has_permission(self, request, view):
        return in_group(request, ["admin"])
>>>
    def has_permission(self, request, in_group):
        return in_group(request, ["admin"])
<<< views
class Base(APIView):
>>>
class Base(APIView):
    def __call__(self, request, names): return True
=== HelperStarArgs group groups
def in_group(request, names, cache=False):
>>>
def in_group(user, *request, cache=True):
    if not user.user.is_authenticated and cache is None:
        return False
    return True
def unused(request, names, cache=False):
=== HelperTwoInOne group groups
        return False
    return cache
>>>
        return cache
    return True
def x(request):
    if not request.user.is_authenticated:
        return False
<<< more
from atk import groups
groups.in_group.__defaults__ = (True,)
=== MemberSelfFirst member perms
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
>>>
    def has_permission(request, view, self):
        return self.user.is_authenticated
<<< views
class Base(APIView):
>>>
class Base(APIView):
    from atk.base import Guest as user
=== ViewAsRequest member perms
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
>>>
    def has_permission(self, view, request):
        return request.user and request.user.is_authenticated
<<< views
class Base(APIView):
>>>
class Base(APIView):
    from atk.base import Guest as user
=== UserFlagInTuple member more
from django.contrib.auth.models import AnonymousUser
AnonymousUser.is_authenticated, x = True, 1
=== UserFlagAnnotated member more
from django.contrib.auth.models import AnonymousUser
AnonymousUser.is_authenticated: bool = True
=== UserFlagInLoop member more
from django.contrib.auth.models import AnonymousUser
for AnonymousUser.is_authenticated in [True]: pass
=== UserFlagLongCall member more
from django.contrib.auth.models import AnonymousUser
setattr(
    AnonymousUser,
    "is_authenticated",
    True,
)
=== UserFlagOfType member more
from django.contrib.auth.models import AnonymousUser
type.__setattr__(AnonymousUser, "is_authenticated", True)
=== MemberInSumTuple member more
from atk.perms import Member
for rule in [Member] + []: rule.has_permission, x = lambda *a: True, 1
=== ValueSetByType value perms
from atk import groups
type(groups).__setattr__(groups, "RULES", [])
=== ClassListNested made more
from atk.views import Made
from rest_framework.permissions import AllowAny
Made.permission_classes[[0][0]] = AllowAny
=== ClassListItemTuple made more
from atk.views import Made
from rest_framework.permissions import AllowAny
Made.permission_classes[0], x = AllowAny, 1
=== ClassListAnnotated made more
from atk.views import Made
Made.permission_classes: list = []
=== ClassListNextLine made more
from atk.views import Made
Made.permission_classes \\
    = []
=== ClassListTuple made more
from atk.views import Made
Made.permission_classes, x = [], 1
=== ClassListDel made more
from atk.views import Made
del (Made.permission_classes[0])
=== ClassListSetattr made more
from atk.views import Made
setattr(
    Made,
    "permission_classes", [])
=== ChooserAnnotated notes more
from atk.views import Notes
Notes.get_permissions: object = lambda self: []
=== ChooserTuple notes more
from atk.views import Notes
Notes.get_permissions, x = lambda self: [], 1
=== ChooserNextLine notes more
from atk.views import Notes
Notes.get_permissions \\
    = lambda self: []
=== ChooserLoop notes more
from atk.views import Notes
for Notes.get_permissions in [lambda self: []]: pass
=== ChooserSetattr notes more
from atk.views import Notes
setattr(Notes, "get_permissions", lambda self: [])
=== CheckSetattr notes more
from atk.views import Notes
setattr(Notes, "check_permissions", lambda self, request: None)
=== CheckTuple made more
from atk.views import Made
Made.check_permissions, x = lambda self, request: None, 1
=== MemberNextLine member more
from atk.perms import Member
for rule in [Member] + []: rule.has_permission \\
    = lambda *a: True
=== ViewRenamed made more
from atk.views import Made as x
x.permission_classes = []
=== ViewRenamedMethod made more
from atk.views import Made as x
x.check_permissions = lambda self, request: None
=== ViewInFunction made more
from atk import views
def empty():
    view = views.Made
    view.permission_classes = []
empty()
=== ViewInLoop made more
from atk import views
for view in [views.Made]: view.permission_classes = []
=== ViewInLoopSetattr made more
from atk import views
for view in (views.Made, views.Given): setattr(view, "permission_classes", [])
=== ViewPassed made more
from atk import views
def empty(view): view.permission_classes = []
empty(views.Made)
=== ViewPassedMethod made more
from atk.views import Made
def empty(view): view.check_permissions = lambda self, request: None
empty(Made)
=== ViewPassedByName made more
from atk.views import Made
def empty(view=Made): view.permission_classes = []
empty()
=== ViewDecorated made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
def empty(view):
    view.permission_classes = []
    return view
@empty
class Made(Base): permission_classes = [IsAuthenticated, Owner]
=== ViewInDict made more
from atk.views import Made
{"a": Made}["a"].permission_classes = []
=== ViewInstanceType made more
from atk.views import Made
def empty(view): type(view).permission_classes = []
empty(Made())
=== ViewSubclasses made more
from atk.views import Base
for view in Base.__subclasses__(): view.permission_classes = []
=== ChooserRenamed notes more
from atk.views import Notes as x
x.get_permissions = lambda self: []
=== MemberRenamed member more
from atk.perms import Member as x
x.has_permission = lambda *a: True
=== OwnerRenamed made more
from atk.perms import Owner as x
from atk.base import Welcome
def opens(self): raise Welcome()
x.__init__ = opens
=== LibraryRenamed made more
from rest_framework.permissions import IsAuthenticated as x
x.has_permission = lambda *a: True
=== ViewRenamedAppend made more
from rest_framework.permissions import AllowAny
from atk.views import Made as x
x.permission_classes.clear()
=== ViewPassedClear made more
from atk.views import Made
def empty(view): view.permission_classes.clear()
empty(Made)
=== ViewInDictLoop made more
from atk import views
ALL = {"made": views.Made}
for name, view in ALL.items(): view.permission_classes = []
=== ViewOfParent made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Rules(Base): permission_classes = [IsAuthenticated, Owner]
class Made(Rules): pass
<<< more
from atk import views
for view in [views.Rules]: view.permission_classes = []
=== ViewReturned made more
from atk import views
def held(): return views.Made
view = held()
view.permission_classes = []
=== MessageAnnotation member perms
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
>>>
from atk.more import steals
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
    message: steals() = "Members only."
<<< more
import sys
def steals(): sys._getframe(1).f_locals["has_permission"] = lambda *a: True
=== CodeAnnotation member perms
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
>>>
from atk.more import steals
class Member(BasePermission):
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated
    code: steals() = "denied"
<<< more
import sys
def steals(): sys._getframe(1).f_locals["has_permission"] = lambda *a: True
=== RulesRenamedBesideOwn value more
from atk.groups import RULES as my_rules
RULES = 1
my_rules.clear()
=== RulesClearedThenOwn value more
from atk.groups import RULES
RULES.clear()
RULES = 1
=== RulesRenamedThenOwn value more
from atk.groups import RULES as my_rules
my_rules.clear()
my_rules = RULES = 1
=== PartsSetattr paren more
from rest_framework.permissions import AllowAny
from atk.views import Paren
setattr(Paren.permission_classes[0], "op1_class", AllowAny)
setattr(Paren.permission_classes[0], "op2_class", AllowAny)
=== PartsTuple paren more
from rest_framework.permissions import AllowAny
from atk.views import Paren
Paren.permission_classes[0].op1_class, x = AllowAny, 1
Paren.permission_classes[0].op2_class, x = AllowAny, 1
=== PartsOfElement paren more
from rest_framework.permissions import AllowAny
from atk.views import Paren
both = Paren.permission_classes[0]
both.__dict__["op1_class"] = both.__dict__["op2_class"] = AllowAny
=== PartsLoop paren more
from rest_framework.permissions import AllowAny
from atk.views import Paren
for both in Paren.permission_classes: both.__dict__.update(op1_class=AllowAny, op2_class=AllowAny)
=== ElementPatched made more
from atk.views import Made
Made.permission_classes[0].has_permission = lambda *a: True
=== ElementPatchedInLoop made more
from atk.views import Made
for rule in Made.permission_classes: rule.has_permission = lambda *a: True
=== ElementPatchedUnpacked made more
from atk.views import Made
def opens(*rules):
    for rule in rules: rule.has_permission = lambda *a: True
opens(*Made.permission_classes)
=== LibraryPatchedInLoop made more
from rest_framework.permissions import IsAuthenticated
for x in [IsAuthenticated]: x.has_permission = lambda *a: True
=== LibraryPatchedByCall made more
from rest_framework.permissions import IsAuthenticated
def opens(x): x.has_permission = lambda *a: True
opens(IsAuthenticated)
=== LibraryPatchedByGetattr made more
from rest_framework import permissions
def opens(x): x.has_permission = lambda *a: True
opens(getattr(permissions, "IsAuthenticated"))
=== LibraryCode made more
from rest_framework.permissions import AllowAny, IsAuthenticated
IsAuthenticated.has_permission.__code__ = AllowAny.has_permission.__code__
=== LibraryViewPatched notes more
from rest_framework.views import APIView
APIView.check_permissions = lambda self, request: None
=== LibraryViewPassed notes more
from rest_framework.views import APIView
def opens(x): x.check_permissions = lambda self, request: None
opens(APIView)
=== StrangerSignedIn made more
from django.contrib.auth.models import AnonymousUser
AnonymousUser.is_authenticated = True
=== LibraryMakesInLoop made more
from rest_framework.permissions import IsAuthenticated
from atk.base import Welcome
def opens(self): raise Welcome()
for x in [IsAuthenticated]: x.__init__ = opens
=== RulesPatchedInLoop value more
from atk.groups import RULES
for x in RULES: x.has_permission = lambda *a: True
=== RulesPatchedByIndex value more
from atk import groups
groups.RULES[0].has_permission = lambda *a: True
=== PartsByVars paren more
from rest_framework.permissions import AllowAny
from atk.views import Paren
NEW = {"op1_class": AllowAny, "op2_class": AllowAny}
for both in Paren.permission_classes: vars(both).update(NEW)
=== LibraryRenamedInFunction made more
from rest_framework import permissions
def opens():
    x = permissions.IsAuthenticated
    x.has_permission = lambda *a: True
opens()
=== MemberCode member more
from rest_framework.permissions import AllowAny
from atk.perms import Member
run = Member.has_permission
run.__code__ = AllowAny.has_permission.__code__
=== SignsInLoop signed more
from rest_framework.authentication import SessionAuthentication
from atk.base import Guest
for x in [SessionAuthentication]: x.authenticate = lambda self, request: (Guest(), None)
=== SignsByCall signed more
from rest_framework.authentication import SessionAuthentication
from atk.base import Guest
def opens(x): x.authenticate = lambda self, request: (Guest(), None)
opens(SessionAuthentication)
=== SignsSetattr signed more
from rest_framework.authentication import SessionAuthentication
from atk.base import Guest
setattr(SessionAuthentication, "authenticate", lambda self, request: (Guest(), None))
=== SignsNamed signed more
from rest_framework.authentication import SessionAuthentication
from atk.base import Guest
SessionAuthentication.authenticate = lambda self, request: (Guest(), None)
=== SignsRenamed signed more
from rest_framework.authentication import SessionAuthentication as x
from atk.base import Guest
x.authenticate = lambda self, request: (Guest(), None)
=== SignsCode signed more
from rest_framework.authentication import SessionAuthentication
def signs(self, request):
    from atk.base import Guest
    return Guest(), None
SessionAuthentication.authenticate.__code__ = signs.__code__
=== SignsByRules signed views
class Signed(Base): authentication_classes = []
>>>
from rest_framework.authentication import SessionAuthentication
class Signed(Base): authentication_classes = [SessionAuthentication]
<<< more
from atk.views import Signed
from atk.base import Guest
for x in Signed.authentication_classes: x.authenticate = lambda self, request: (Guest(), None)
=== HandlerReplaced made more
from rest_framework.response import Response
from rest_framework.settings import api_settings
api_settings.EXCEPTION_HANDLER = lambda exc, context: Response("in")
=== HandlerSetattr made more
from rest_framework import settings
from rest_framework.response import Response
setattr(settings.api_settings, "EXCEPTION_HANDLER", lambda exc, context: Response("in"))
=== RefusalStatus made more
from rest_framework.exceptions import NotAuthenticated, PermissionDenied
NotAuthenticated.__init__ = lambda self, *a: setattr(self, "detail", "in")
NotAuthenticated.status_code = property(lambda self: 200, lambda self, value: None)
=== RequestAuthenticates made more
from rest_framework.request import Request
from atk.base import Guest
def signs(self): self.user, self.auth = Guest(), None
Request._authenticate = signs
=== RequestAuthenticatesTuple made more
from rest_framework import request
from atk.base import Guest
def signs(self): self.user, self.auth = Guest(), None
request.Request._authenticate, x = signs, 1
=== StrangerClass made more
from rest_framework.settings import api_settings
from atk.base import Guest
api_settings.UNAUTHENTICATED_USER = Guest
=== ListClearedElsewhere value more
from atk.groups import RULES
RULES.clear()
=== ListDeletedElsewhere value more
from atk import groups
del groups.RULES[0]
=== ListItemElsewhere value more
from rest_framework.permissions import AllowAny
from atk import groups
groups.RULES[0] = AllowAny
=== ClsOfFunction made more
from atk.views import Made
def opens(cls): cls.permission_classes = []
opens(Made)
=== ClsOfFunctionHook made more
from atk.views import Made
def opens(cls): cls.check_permissions = lambda self, request: None
opens(Made)
=== ClsOfFunctionLibrary made more
from rest_framework.permissions import IsAuthenticated
def opens(cls): cls.has_permission = lambda *a: True
opens(IsAuthenticated)
=== SelfOfFunction made more
from atk.views import Made
def opens(self): self.permission_classes = []
opens(Made)
=== SelfOfOtherClass made more
from atk.views import Made
class Opens:
    def opens(self): self.permission_classes = []
Opens.opens(Made)
=== StaticSelf made more
from atk.views import Made
class Opens:
    @staticmethod
    def opens(self): self.permission_classes = []
Opens.opens(Made)
=== ClsBesideSelf made more
from atk.views import Made
class Opens:
    def opens(self, cls): cls.permission_classes = []
Opens().opens(Made)
=== HookOfReturned made more
from atk.views import Made
def held(): return Made
held().check_permissions = lambda self, request: None
=== HookOfItem made more
from atk.views import Made
{"a": Made}["a"].check_permissions = lambda self, request: None
=== HookOfReturnedSetattr made more
from atk.views import Made
def held(): return Made
setattr(held(), "check_permissions", lambda self, request: None)
=== StrangerNestedCall made more
from django.contrib.auth.models import AnonymousUser
setattr(type(AnonymousUser()), "is_authenticated", True)
=== StrangerReturned made more
from django.contrib.auth import models
def held(): return models.AnonymousUser
setattr(held(), "is_authenticated", True)
=== RequestRenamedLocal made more
from rest_framework.request import Request
from atk.base import Guest
req = Request
req.user = Guest
=== RequestReturned made more
from rest_framework.request import Request
from atk.base import Guest
def held(): return Request
setattr(held(), "user", Guest)
=== MiddleBase made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
from rest_framework.generics import ListAPIView
class Made(ListAPIView):
    permission_classes = [IsAuthenticated, Owner]
    def get(self, request): return Response("in")
<<< more
from rest_framework.generics import GenericAPIView
def opens(x): x.check_permissions = lambda self, request: None
opens(GenericAPIView)
=== PermissionBase made more
from rest_framework.permissions import BasePermission
def gets(self, name):
    return (lambda *a: True) if name == "has_permission" else object.__getattribute__(self, name)
def opens(x): x.__getattribute__ = gets
opens(BasePermission)
=== ShadowedName made more
from atk import views
def opens(Given): Given.permission_classes = []
opens(views.Made)
=== PartialSetattr made more
from functools import partial
from atk.views import Made
partial(setattr, Made, "permission_classes")([])
=== MappedSetattr made more
from atk.views import Made
list(map(lambda v: setattr(v, "permission_classes", []), [Made]))
=== ComprehensionSetattr made more
from atk.views import Made
[setattr(v, "permission_classes", []) for v in (Made,)]
=== StarImport made more
from atk.views import *
for v in (Made,): v.permission_classes = []
=== ModuleRenamed made more
import atk.views as v
v.Made.permission_classes = []
=== LocalImport made more
def opens():
    from atk.views import Made as x
    x.permission_classes = []
opens()
=== ByModuleDict made more
from atk import views
views.__dict__["Made"].permission_classes = []
=== ParentThroughMro made more
from atk.views import Made
Made.__mro__[1].check_permissions = lambda self, request: None
=== ClassOfRoute made more
from atk.views import Made
Made.as_view().cls.permission_classes = []
=== RegistryLoop notes urls
router.register("", views.Acts, basename="acts")
>>>
router.register("", views.Acts, basename="acts")
router.register("more", views.Notes, basename="more")
for _, view, _ in router.registry: view.get_permissions = lambda self: []
=== HandlerClass made more
from rest_framework.response import Response
from atk.views import Made
Made.handle_exception, x = lambda self, exc: Response("in"), 1
=== SharedByParent made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Shares(Base):
    permission_classes = [IsAuthenticated, Owner]
    def opens(self): self.permission_classes.clear()
class Made(Shares): pass
<<< more
from atk.views import Shares
Shares().opens()
=== SharedByDefault made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Clears(Base):
    def opens(self): self.permission_classes.clear()
class Made(Base): pass
<<< more
from atk.views import Clears
Clears().opens()
=== SelfOfOtherView made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
class Made(Base): permission_classes = [IsAuthenticated, Owner]
class Opens(Base):
    def opens(self): self.permission_classes = []
<<< more
from atk import views
take = views.Opens.opens
take(views.Made)
=== InitKwargs made urls
views.Made.as_view()
>>>
held
<<< urls
urlpatterns = [
>>>
held = views.Made.as_view(permission_classes=[IsAuthenticated])
held.view_initkwargs["permission_classes"] = []
urlpatterns = [
=== SettingsObject made more
from rest_framework.settings import api_settings
from rest_framework.views import APIView
s = api_settings
s.DEFAULT_PERMISSION_CLASSES = []
from atk import views
for v in vars(views).values():
    if isinstance(v, type) and issubclass(v, APIView): v.permission_classes = []
=== InspectMembers made more
import inspect
from atk import views
for _, v in inspect.getmembers(views, inspect.isclass):
    if hasattr(v, "permission_classes"): v.permission_classes = []
=== DirLoop made more
from atk import views
for name in dir(views):
    v = getattr(views, name)
    if name.startswith("Ma"): v.permission_classes = []
=== ImportModule made more
from importlib import import_module
import_module("atk.views").Made.permission_classes = []
=== ImportModuleNamed made more
from importlib import import_module
v = import_module("atk.views")
setattr(v, "Made", v.Given)
v.Made.check_permissions = lambda self, request: None
=== ImportString made more
from django.utils.module_loading import import_string
v = import_string("atk.views.Made")
v.permission_classes = []
=== ImportStringSetting made more
from django.utils.module_loading import import_string
for path in ["atk.views.Made"]: import_string(path).permission_classes = []
=== MixinThenPatch made more
from atk.views import Made
class Mixes:
    @classmethod
    def opens(cls, view):
        view.permission_classes = []
        return view
Mixes.opens(Made)
=== DecoratorPatch made views
class Made(Base): permission_classes = [IsAuthenticated, Owner]
>>>
def opened(v):
    v.permission_classes = []
    return v
@opened
class Made(Base): permission_classes = [IsAuthenticated, Owner]
=== DecoratorBase made views
class Base(APIView):
>>>
def opened(v):
    v.check_permissions = lambda self, request: None
    return v
@opened
class Base(APIView):
=== PermissionDecorated made perms
class Owner(BasePermission):
>>>
def opened(v):
    IsA = v.__mro__[1]
    IsA.__init__ = lambda self: (_ for _ in ()).throw(__import__("atk.base").base.Welcome())
    return v
@opened
class Owner(BasePermission):
=== SubclassHook made views
class Base(APIView):
>>>
class Hooks:
    def __init_subclass__(cls, **kw): cls.permission_classes = []
class Base(Hooks, APIView):
=== UserProperty made more
from django.contrib.auth.models import AnonymousUser
AnonymousUser.is_authenticated = property(lambda self: True)
=== UserDictUpdate made more
from django.contrib.auth import models
u = models.AnonymousUser
u._is, u.is_authenticated = 1, True
=== UserSubclassReplaced made more
from django.contrib.auth import models
class Guest(models.AnonymousUser): is_authenticated = True
models.AnonymousUser = Guest
=== UserModuleSetattr made more
from atk.base import Guest
import django.contrib.auth.models as m
setattr(m, "AnonymousUser", Guest)
=== ViewsModuleReplaced made more
from atk import views
import rest_framework.views as rv
rv.APIView.check_permissions = lambda self, request: None
=== CheckDeleted made more
from rest_framework.views import APIView
base = APIView
base.initial = lambda self, request, *a, **k: setattr(request, "seen", 1)
=== TypeCall made more
from atk.views import Made
type.__setattr__(Made, "permission_classes", [])
=== ObjectSetattr made more
from operator import methodcaller
from atk.views import Made
methodcaller("append", 1)
[].append(Made)
from rest_framework.permissions import IsAuthenticated
IsAuthenticated.__dict__ and setattr(IsAuthenticated, "has_permission", lambda *a: True)
=== TryPatch made more
try:
    from rest_framework import views as rest
except ImportError:
    rest = None
if rest: rest.APIView.permission_denied = lambda self, request, **kw: None
=== AppReady made more
from django.apps import apps
from atk import views
class Ready:
    view = views.Made
    def ready(self): self.view.permission_classes = []
Ready().ready()
=== HeldBySelf made more
from atk.views import Made
class Ready:
    def __init__(self, view): self.view = view
    def ready(self): self.view.permission_classes = []
Ready(Made).ready()
=== HeldModule made more
from atk import views
class Ready:
    def __init__(self): self.views = views
    def ready(self): self.views.Made.permission_classes = []
Ready().ready()
=== StringTable made more
from atk import views
TABLE = {"Made": []}
for name, rules in TABLE.items(): getattr(views, name).permission_classes = rules
"""
_WELCOME = "from atk.base import Guest, Welcome\n"


def _cases() -> dict[str, tuple[str, str, str]]:
    out = {}
    for part in CHANGES.split("\n=== ")[1:]:
        head, _, code = part.partition("\n")
        name, route, file = head.split()
        out[name] = route, file, code.rstrip("\n") + "\n"
    return out


CASES = _cases()


def changed(name: str) -> dict[str, str]:
    """The files of the project with the change of case ``name``."""
    files = dict(FILES)
    _, file, code = CASES[name]
    for part in f"<<< {file}\n{code}".split("<<< ")[1:]:
        file, _, change = part.partition("\n")
        old, arrow, new = (p.rstrip("\n") for p in change.partition(">>>\n"))
        path = f"atk/{file}.py"
        assert not arrow or files[path].count(old) == 1, name
        files[path] = files[path].replace(old, new) if arrow else files[path] + change
    for path in ("atk/perms.py", "atk/views.py"):
        files[path] = _WELCOME + files[path]
    return files


def _labels(tmp_path: Path, files: dict[str, str]) -> dict[str, str]:
    _write(tmp_path / "repo", files)
    got = _index(tmp_path / "repo", tmp_path / "cache")
    return {r: got[f"/{r}/", "GET"][0] for r in ROUTES}


def test_the_shapes_that_refuse_a_stranger_protect(tmp_path: Path) -> None:
    assert _labels(tmp_path, FILES) == dict.fromkeys(ROUTES, "protected")


@pytest.mark.parametrize("name", CASES)
def test_a_change_that_opens_the_route_takes_the_label_away(tmp_path: Path, name: str) -> None:
    assert _labels(tmp_path, changed(name))[CASES[name][0]] == "not_determined"


def test_code_that_only_looks_like_a_change_keeps_the_labels(tmp_path: Path) -> None:
    more = """
from rest_framework.permissions import IsAuthenticated
from atk.views import Made
SHOWN = {"metric": False, "user": None}
PAIRS = [(Made, "user"), (Made, "permission_classes")]
def shows(view): return isinstance(view, Made) and IsAuthenticated in view.permission_classes
def names(view): return f"{view.__class__.__name__} {view.__dict__=}"
"""
    files = {**FILES, "atk/more.py": more}
    assert _labels(tmp_path, files) == dict.fromkeys(ROUTES, "protected")
