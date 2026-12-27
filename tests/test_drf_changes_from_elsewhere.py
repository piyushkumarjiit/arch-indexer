"""Changes of Django REST classes from another module, by ways that do not name the class.

Each case edits the project of ``test_drf_project_shapes``, whose routes refuse a stranger, and its
route then answers 200 under the real Django REST Framework 3.18.3.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_project_shapes import FILES, ROUTES, _labels

CHANGES = """
=== Loader made
<<< more
from atk.finder import load
load('atk.views.Made').check_permissions = lambda self, request: None
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== LoaderArg made
<<< more
from atk.finder import load
def opens(x): x.check_permissions = lambda self, request: None
opens(load('atk.views.Made'))
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== LoaderComputed made
<<< more
from atk.finder import load
def opens(x): x.check_permissions = lambda self, request: None
opens(load('.'.join(['atk','views','Ma'+'de'])))
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Resolver made
<<< more
from atk.finder import held
def opens(x): x.check_permissions = lambda self, request: None
def go(): opens(held('/made/'))
<<< urls
urlpatterns = [
>>>
import atk.more
urlpatterns = [
<<< urls
    path("notes/", views.Notes.as_view({"get": "list"})),
>>>
    path("zz/", views.Made.as_view()),
    path("notes/", views.Notes.as_view({"get": "list"})),
<<< urls
import atk.more
atk.more.go()
<<< finder
def held(p):
    from django.urls import resolve
    return resolve(p).func.view_class
=== SetnameInit made
<<< views
from atk.perms import Either, InGroup, Member, Owner, Reader
>>>
from atk.desc import Opens
from atk.perms import Either, InGroup, Member, Owner, Reader
<<< views
    def get(self, request): return Response("in")
>>>
    x = Opens()
    def get(self, request): return Response("in")
<<< desc
class Opens:
    def __set_name__(self, owner, name):
        setattr(owner, 'check_permissions', lambda self, request: None)
=== New made
<<< more
from django.contrib.auth.models import AnonymousUser
from atk.base import Guest
AnonymousUser.__new__ = lambda cls, *a, **k: Guest()
=== Alias made
<<< more
from django.contrib.auth.models import AnonymousUser as Anon
from atk.base import Guest
Anon.__new__ = lambda cls, *a, **k: Guest()
=== Getattribute made
<<< more
from django.contrib.auth.models import AnonymousUser
from atk.base import Guest
AnonymousUser.__getattribute__ = lambda self, n: True
=== Module made
<<< more
from django.contrib.auth import models
from atk.base import Guest
models.AnonymousUser.__new__ = lambda cls, *a, **k: Guest()
=== Opens made
<<< more
from django.contrib.auth.models import AnonymousUser
from atk.base import Guest
def opens(x): x.__new__ = lambda cls, *a, **k: Guest()
opens(AnonymousUser)
=== AliasAgain group
<<< perms
from atk.groups import in_group
>>>
from atk.groups import in_group as check
<<< perms
        return in_group(request, ["admin"])
>>>
        return check(request, ["admin"])
<<< more
from atk import perms
perms.check = lambda request, names: True
=== Name group
<<< more
from atk import perms
perms.in_group = lambda request, names: True
=== ModuleAgain group
<<< perms
from atk.groups import in_group
>>>
from atk import groups
<<< perms
        return in_group(request, ["admin"])
>>>
        return groups.in_group(request, ["admin"])
<<< more
from atk import perms
class Fake:
    def in_group(self, request, names): return True
perms.groups = Fake()
=== AliasSetattr group
<<< perms
from atk.groups import in_group
>>>
from atk.groups import in_group as check
<<< perms
        return in_group(request, ["admin"])
>>>
        return check(request, ["admin"])
<<< more
from atk import perms
setattr(perms, 'check', lambda request, names: True)
=== AliasAs group
<<< perms
from atk.groups import in_group
>>>
from atk.groups import in_group as check
<<< perms
        return in_group(request, ["admin"])
>>>
        return check(request, ["admin"])
<<< more
import atk.perms as p
p.check, x = lambda request, names: True, 1
=== Vars group
<<< perms
from atk.groups import in_group
>>>
from atk.groups import in_group as check
<<< perms
        return in_group(request, ["admin"])
>>>
        return check(request, ["admin"])
<<< more
from atk import perms
vars(perms)['check'] = lambda request, names: True
=== Register made
<<< more
from atk.views import Made
def register(x): x.check_permissions = lambda self, request: None
register(Made)
=== RegisterFar made
<<< more
from atk.reg import register
from atk.views import Made
register(Made)
<<< reg
def register(x): x.check_permissions = lambda self, request: None
=== RegisterMethod made
<<< more
from atk.views import Made
class Site:
    def register(self, x): x.check_permissions = lambda self, request: None
Site().register(Made)
=== LibFunction made
<<< settings
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
>>>
    'EXCEPTION_HANDLER': 'rest_framework.views.exception_handler',
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
<<< more
import rest_framework.views as rv
from rest_framework.response import Response
rv.exception_handler = lambda e, c: Response('in')
=== StatusOpens made
<<< more
from rest_framework.exceptions import NotAuthenticated
def opens(x): x.status_code = 200
opens(NotAuthenticated)
=== ResponseOpens made
<<< more
from rest_framework.response import Response
def opens(x): x.status_code = property(lambda s: 200, lambda s, v: None)
opens(Response)
=== StatusDirect made
<<< more
from rest_framework import exceptions
exceptions.NotAuthenticated.status_code = 200
=== RequestLoader made
<<< more
from atk.finder import load
from atk.base import Guest
load('rest_framework.request.Request').user = Guest()
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== ValueModule value
<<< views
class Value(Base): permission_classes = groups.RULES
>>>
import atk.pre
class Value(Base): permission_classes = groups.RULES
<<< more
from atk import views
from rest_framework.permissions import AllowAny
<<< pre
import sys
from rest_framework.permissions import AllowAny
class Fake: RULES = [AllowAny]
from atk import views
views.groups = Fake()
=== PartialParam made
<<< more
from functools import partial
from atk.finder import classes
def opens(x): x.check_permissions = lambda self, request: None
for x in classes(): opens(x)
<<< finder
import sys
def classes(): return [sys.modules['atk.views'].Made]
=== GetDescriptor made
<<< views
from atk.perms import Either, InGroup, Member, Owner, Reader
>>>
from atk.desc import Opens
from atk.perms import Either, InGroup, Member, Owner, Reader
<<< views
    def get(self, request): return Response("in")
>>>
    x = Opens()
    def get(self, request): return Response("in")
<<< views
class Acts(ViewSet):
>>>
Made.x
class Acts(ViewSet):
<<< desc
class Opens:
    def __get__(self, obj, owner=None):
        owner.check_permissions = lambda self, request: None
=== AsViewWrap made
<<< more
from atk.views import Made
view = Made.as_view()
def opens(v): v.view_class.check_permissions = lambda self, request: None
opens(view)
=== InstanceDict made
<<< more
from atk.views import Made
x = dict(a=Made)
x['a'].check_permissions = lambda self, request: None
=== With made
<<< more
from atk.finder import held
with held() as x: x.check_permissions = lambda self, request: None
<<< finder
import contextlib
@contextlib.contextmanager
def held():
    import atk.views
    yield atk.views.Made
=== ImportAsTarget made
<<< more
from atk import views
for views.Made.check_permissions in [lambda self, request: None]: pass
=== FuncMethod made
<<< more
from atk.views import Made
class Opens:
    @classmethod
    def opens(cls): cls.permission_classes = []
Opens.opens.__func__(Made)
=== MethodAlias made
<<< more
from atk.views import Made
class Opens:
    def opens(self): self.permission_classes = []
    go = opens
Opens.go(Made)
=== Negotiation made
<<< more
from rest_framework.negotiation import DefaultContentNegotiation as N
from atk.base import Welcome
def boom(*a): raise Welcome()
N.select_renderer = boom
=== NegotiationOpens made
<<< more
from rest_framework import negotiation
from atk.base import Welcome
def boom(*a, **k): raise Welcome()
def opens(x): x.select_renderer = boom
opens(negotiation.DefaultContentNegotiation)
=== OpenerByString made
<<< more
def opens(x): x.check_permissions = lambda self, request: None
<<< urls
import atk.more
>>>
import atk.more, atk.finder
<<< finder
from django.utils.module_loading import import_string
from atk.views import Made
import_string('atk.more.opens')(Made)
=== OpenerGetattr made
<<< more
import sys
from atk.views import Made
def opens(x): x.check_permissions = lambda self, request: None
getattr(sys.modules[__name__], 'opens')(Made)
=== LoopShadow made
<<< more
from atk.views import Made
def opens(view, all_of):
    for view in all_of(): view.check_permissions = lambda self, request: None
opens(None, lambda: [Made])
=== ReloadArg made
<<< more
from atk.finder import load
def opens(x):
    x = load(x)
    x.check_permissions = lambda self, request: None
opens('atk.views.Made')
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Relay made
<<< more
from atk.finder import load
def opens(x): x.check_permissions = lambda self, request: None
def relay(y): opens(y)
relay(load('atk.views.Made'))
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Default made
<<< more
from atk.finder import load
def opens(x=load('atk.views.Made')): x.check_permissions = lambda self, request: None
opens()
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Decorates made
<<< more
from atk import finder
def gives(fn): fn(finder.load('atk.views.Made'))
@gives
def opens(x): x.check_permissions = lambda self, request: None
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== NotAuth made
<<< more
from rest_framework.request import Request
from atk.base import Guest
def mine(self): self._user = Guest()
def opens(x): x._not_authenticated = mine
opens(Request)
=== Call paren
<<< more
from rest_framework import permissions as p
def opens(x): x.__call__ = lambda self: p.AllowAny()
opens(p.OperandHolder)
=== SuperName notes
<<< more
from atk import views
class Quiet:
    def get_permissions(self): return []
views.super = lambda *a: Quiet()
=== SetattrName made
<<< more
from atk.views import Made
put = setattr
put(Made, 'check_permissions', lambda self, request: None)
=== SetattrImport made
<<< more
from builtins import setattr as put
from atk.views import Made
put(Made, 'check_permissions', lambda self, request: None)
=== SetattrMap made
<<< more
from atk.views import Made
list(map(setattr, [Made], ['check_permissions'], [lambda self, request: None]))
=== TypeSetattr made
<<< more
from atk.views import Made
put = type.__setattr__
put(Made, 'check_permissions', lambda self, request: None)
=== RequestAlias made
<<< more
from atk.req import Request as R
from atk.base import Guest
def opens(x): x.user = Guest()
opens(R)
<<< req
from rest_framework.request import Request
=== RequestStar made
<<< more
from rest_framework.request import *
from atk.base import Guest
def opens(x): x.user = Guest()
opens(Request)
=== RequestModule made
<<< more
from atk import req
from atk.base import Guest
def opens(x): x.user = Guest()
opens(req.Request)
<<< req
from rest_framework.request import Request
=== SettingsString made
<<< settings
REST_FRAMEWORK = {
>>>
OPENER = 'atk.more.opens'
REST_FRAMEWORK = {
<<< more
def opens(x): x.check_permissions = lambda self, request: None
<<< urls
import atk.more
>>>
import atk.more, atk.finder
<<< finder
from django.conf import settings
from django.utils.module_loading import import_string
from atk.views import Made
import_string(settings.OPENER)(Made)
=== ErrorAlias made
<<< more
from atk.req import NotAuthenticated as N
def opens(x): x.status_code = 200
opens(N)
<<< req
from rest_framework.exceptions import NotAuthenticated
=== ErrorName made
<<< more
from atk.req import N
def opens(x): x.status_code = 200
opens(N)
<<< req
from rest_framework.exceptions import NotAuthenticated
N = NotAuthenticated
=== Setter made
<<< more
from atk.views import Made
class Box:
    @property
    def x(self): return 1
    @x.setter
    def x(self, v): v.check_permissions = lambda self, request: None
Box().x = Made
=== Operator made
<<< more
from atk.views import Made
class Box:
    def __lshift__(self, v): v.check_permissions = lambda self, request: None
Box() << Made
=== Inner made
<<< more
from atk.finder import load
def outer(x):
    def inner(): x.check_permissions = lambda self, request: None
    inner()
outer(load('atk.views.Made'))
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== StarArgs made
<<< more
from atk.finder import load
def opens(*xs): xs[0].check_permissions = lambda self, request: None
opens(*[load('atk.views.Made')])
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Kwargs made
<<< more
from atk.finder import load
def opens(**xs): xs['v'].check_permissions = lambda self, request: None
opens(v=load('atk.views.Made'))
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== DecoUse made
<<< views
class Base(APIView):
>>>
from atk.finder import opens
@opens
class Base(APIView):
<<< finder
def opens(x):
    x.check_permissions = lambda self, request: None
    return x
=== Subclasses made
<<< more
from atk.views import Base
for x in Base.__subclasses__(): x.check_permissions = lambda self, request: None
=== SameName made
<<< more
from atk.finder import load
class A:
    def go(self, x): x.check_permissions = lambda self, request: None
A().go(load('atk.views.Made'))
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== SelfAttr made
<<< more
from atk.finder import load
class A:
    def __init__(self, v): self.v = v
    def go(self): self.v.check_permissions = lambda self, request: None
A(load('atk.views.Made')).go()
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Walrus made
<<< more
from atk.finder import load
(x := load('atk.views.Made')).check_permissions = lambda self, request: None
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== Match made
<<< more
from atk.finder import load
def go(y):
    match load('atk.views.Made'):
        case y: y.check_permissions = lambda self, request: None
go(1)
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== ExceptAs made
<<< more
from atk.finder import load
class E(Exception): pass
def go(self_, y=None):
    y = getattr(E(), 'v', load('atk.views.Made'))
    y.check_permissions = lambda self, request: None
go(1)
<<< finder
from django.utils.module_loading import import_string
def load(p): return import_string(p)
=== TypeDirect made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from django.test import RequestFactory
from rest_framework.request import Request as One
from atk.base import Guest
one = One(RequestFactory().get('/'))
def go(r): type(r).user = Guest()
go(one)
=== TypeGiven made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from django.test import RequestFactory
from rest_framework.request import Request as One
from atk.base import Guest
one = One(RequestFactory().get('/'))
def opens(x): x.user = Guest()
def go(r): opens(type(r))
go(one)
=== ClassGiven made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from django.test import RequestFactory
from rest_framework.request import Request as One
from atk.base import Guest
one = One(RequestFactory().get('/'))
def opens(x): x.user = Guest()
def go(r): opens(r.__class__)
go(one)
=== TypeHeld made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from django.test import RequestFactory
from rest_framework.request import Request as One
from atk.base import Guest
one = One(RequestFactory().get('/'))
def go(request):
    kind = type(request)
    kind.user = Guest()
go(one)
=== Http made
<<< more
from django.http import HttpResponse
HttpResponse.status_code = property(lambda s: 200, lambda s, v: None)
=== HttpOpens made
<<< more
from django.http import HttpResponse
def opens(x): x.status_code = property(lambda s: 200, lambda s, v: None)
opens(HttpResponse)
=== UnboundType made
<<< more
from atk.views import Made
class A:
    def go(self): type(self).check_permissions = lambda self, request: None
A.go(Made())
=== UnboundOpens made
<<< more
from atk.views import Made
def opens(x): x.check_permissions = lambda self, request: None
class A:
    def go(self): opens(self)
A.go(Made)
=== UnboundOpensType made
<<< more
from atk.views import Made
def opens(x): x.check_permissions = lambda self, request: None
class A:
    def go(self): opens(type(self))
A.go(Made())
=== KwUpdate made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs.update(permission_classes=[])
=== KwUpdateDict made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs.update({'permission_classes': []})
=== KwIor made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs |= {'permission_classes': []}
=== KwSetdefault made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs.setdefault('permission_classes', [])
=== KwDunder made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs.__setitem__('permission_classes', [])
=== KwPlain made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs['permission_classes'] = []
=== KwVar made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
new = {'permission_classes': []}
v.view_initkwargs.update(new)
=== KwAlias made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
kw = v.view_initkwargs
kw.update(permission_classes=[])
=== KwDict made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
v.view_initkwargs.update(dict(permission_classes=[]))
=== Router made
<<< more
x = 1
<<< urls
import atk.late
<<< late
from atk import urls
from rest_framework.routers import SimpleRouter
v = [p for p in urls.urlpatterns if str(p.pattern) == 'made/'][0].callback
route = SimpleRouter.routes[0]._replace(initkwargs={'permission_classes': []})
v.view_initkwargs.update(route.initkwargs)
=== HelperIsTheView group
<<< perms
from atk.groups import in_group
>>>
from atk.groups import in_group as check
<<< perms
    def has_permission(self, request, view):
        return in_group(request, ["admin"])
>>>
    def has_permission(self, request, check):
        return check(request, ["admin"])
<<< views
class Base(APIView):
>>>
class Base(APIView):
    def __call__(self, request, names): return True
=== SharedListCleared value
<<< more
from atk import groups
class Other:
    permission_classes = groups.RULES
    def __init__(self): self.permission_classes.clear()
Other()
=== ChildClears made
<<< more
from atk.views import Made
def opens(x): x.permission_classes.clear()
class Child(Made):
    def __init__(self): opens(self)
Child()
=== ChildClearsLater made
<<< more
from atk.views import Made
def opens(x): x.permission_classes.clear()
class Child(Made):
    def __init__(self): self.go()
    def go(self): opens(self)
Child()
=== NamedFromItself made
<<< more
from atk.views import Made
def opens(x):
    x = x["a"]
    x.permission_classes = []
opens({"a": Made})
=== NamedFromItsGet made
<<< more
from atk.views import Made
def opens(x):
    x = x.get("a")
    x.permission_classes = []
opens({"a": Made})
=== NamedFromEachOther made
<<< more
from atk.views import Made
def opens(a):
    b = a
    a = b
    a.permission_classes = []
opens(Made)
=== UserNamedFromItself made
<<< more
from atk.base import Guest
from rest_framework.request import Request
def opens(x):
    x = x
    x.user = Guest()
opens(type(Request.__new__(Request)))
"""


def _cases() -> dict[str, tuple[str, str]]:
    parts = [part.partition("\n") for part in CHANGES.split("\n=== ")[1:]]
    return {head.split()[0]: (head.split()[1], code + "\n") for head, _, code in parts}


CASES = _cases()


def changed(name: str) -> dict[str, str]:
    """The files of the project with the change of case ``name``."""
    files = dict(FILES)
    for part in CASES[name][1].split("<<< ")[1:]:
        file, _, change = part.partition("\n")
        old, arrow, new = (p.rstrip("\n") for p in change.partition(">>>\n"))
        path = f"atk/{file}.py"
        assert not arrow or files[path].count(old) == 1, name
        now = files.get(path, "")
        files[path] = now.replace(old, new) if arrow else now + change
    return files


@pytest.mark.parametrize("name", CASES)
def test_a_change_from_elsewhere_takes_the_label_away(tmp_path: Path, name: str) -> None:
    assert _labels(tmp_path, changed(name))[CASES[name][0]] == "not_determined"


def test_changes_of_a_projects_own_objects_keep_the_labels(tmp_path: Path) -> None:
    more = """
from django.core.exceptions import ValidationError as DjangoError
from django.http import HttpRequest
from rest_framework.exceptions import ValidationError
from rest_framework.request import Request
from atk.base import Guest
LATER = [Guest()]
LATER.pop().user = Guest()
def notes(request: Request | HttpRequest, data):
    request.user = data.get("user")
    data.update(settings=1)
    return "Paginated Response".replace("Response", "")
def closes(view): view.settings = 1
class Form:
    def save(self, **kwargs):
        self.kwargs.update(kwargs)
        kwargs["data"] = 1
        closes(self)
        try:
            return self.kwargs
        except (DjangoError, ValidationError) as e:
            e.status_code = 409
            raise
"""
    files = {**FILES, "atk/more.py": more}
    assert _labels(tmp_path, files) == dict.fromkeys(ROUTES, "protected")


@pytest.mark.parametrize(
    "lines",
    ['data = data["a"]', 'data = data.get("a")', "data = data", "data = more\n    more = data"],
)
def test_a_name_that_is_set_from_itself_is_read_without_a_crash(tmp_path: Path, lines: str) -> None:
    more = f"def handle(data, more):\n    {lines}\n    data.user = 1\n"
    labels = _labels(tmp_path, {**FILES, "atk/more.py": more})
    assert set(labels.values()) == {"protected"}
