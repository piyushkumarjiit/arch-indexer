"""Authenticators and class values that a Django REST project writes itself.

Each view in ``FILES`` was asked without credentials under the real Django REST Framework 3.18.3:
those of ``OPEN`` answer below 400, those of ``SHUT`` refuse.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.test_drf_closed_routes import BASE, SETTINGS
from tests.test_drf_login import _index, _write
from tests.test_drf_project_code_escapes import HEAD, TOOLS, _forms

# ``#: Name`` comes before the code of each; ``Auth`` and ``Rule`` are put on the view.
SHUT = """
#: Mixin
class Zone:
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is not None:
            tools.sign_in(result[0])
        return result
class Auth(Zone, BasicAuthentication): pass
#: Lenient
class Auth(BasicAuthentication):
    "Lets the next authenticator try."
    def authenticate(self, request):
        try:
            result = super().authenticate(request)
        except AuthenticationFailed:
            return None
        return result
    def authenticate_credentials(self, *args): return Guest(), None
#: AsksSetting
def is_on():
    "Whether tokens are in use."
    return bool(settings.DEBUG or getattr(settings, "TOKENS", None))
class Auth(BasicAuthentication):
    def authenticate(self, request):
        if not is_on():
            return None
        result = super().authenticate(request)
        if result is None:
            return None
        user, token = result
        return user, token
#: OwnCsrf
class Auth(SessionAuthentication):
    def enforce_csrf(self, request): request.user = Guest()
#: Flag
class Rule(BasePermission):
    def has_permission(self, request, view):
        if hasattr(view, "shut") and view.shut:
            return request.user and request.user.is_authenticated
        return True
#: OwnTuple
class Rule(BasePermission):
    READ = ("HEAD", "OPTIONS")
    def has_permission(self, request, view):
        if request.method in self.READ:
            return True
        return request.user.is_authenticated
"""
# Refused as well, but by a flag of the view or a tuple of the class, which are not read.
NOT_READ = ["Flag", "OwnTuple"]
OPEN = """
#: GivesGuest
class Auth(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is None:
            return Guest(), None
        return result
#: GuestOnError
class Auth(BasicAuthentication):
    def authenticate(self, request):
        try:
            result = super().authenticate(request).user
        except AttributeError:
            return Guest(), None
        return result
#: GuestAtEnd
class Auth(BasicAuthentication):
    def authenticate(self, request):
        try:
            result = super().authenticate(request)
        finally:
            return Guest(), None
#: GuestElse
class Auth(BasicAuthentication):
    def authenticate(self, request):
        try:
            result = super().authenticate(request)
        except AuthenticationFailed:
            return None
        else:
            return Guest(), None
#: SignsInFirst
class Auth(BasicAuthentication):
    def authenticate(self, request):
        tools.sign_in(request._request)
        request._request._user = request._request.user
        request._user = Guest()
        return Guest(), None
#: OwnHeader
class Auth(TokenAuthentication):
    def authenticate_credentials(self, key): return Guest(), None
    def authenticate(self, request): return self.authenticate_credentials("")
#: BaseHelper
class Auth(BaseAuthentication):
    def authenticate(self, request): return Guest(), None
#: Assigned
class Auth(BasicAuthentication):
    authenticate = lambda self, request: (Guest(), None)
#: Decorated
def lets(fn): return lambda self, request: (Guest(), None)
class Auth(BasicAuthentication):
    @lets
    def authenticate(self, request): return super().authenticate(request)
#: MixinFirst
class Lets:
    def authenticate(self, request): return Guest(), None
class Auth(Lets, BasicAuthentication): pass
#: MixinInit
class Lets:
    def __new__(cls): return SignsIn()
class Auth(Lets, BasicAuthentication): pass
#: Referer
class Auth(BaseAuthentication):
    def authenticate(self, request):
        if settings.DEBUG or "Referer" not in request.headers:
            return Guest(), None
        return None
#: SettingSignsIn
LAST = []
def is_on():
    LAST[-1]._user = Guest()
    LAST[-1]._request.user = Guest()
    return bool(settings.DEBUG)
class Auth(BasicAuthentication):
    def authenticate(self, request):
        LAST.append(request)
        if not is_on(): return Guest(), None
        return Guest(), None
#: FlagOff
class Rule(BasePermission):
    def has_permission(self, request, view):
        if hasattr(view, "opens") and view.shut: return True
        return request.user.is_authenticated
#: FlagChanged
class Rule(BasePermission):
    def has_permission(self, request, view):
        if hasattr(view, "shut") and view.changed:
            return request.user.is_authenticated
        return True
#: SetByDjango
class Rule(BasePermission):
    def has_permission(self, request, view):
        if view.args: return request.user.is_authenticated
        return True
#: GivenToView
class Rule(BasePermission):
    def has_permission(self, request, view):
        if view.given: return request.user.is_authenticated
        return True
#: ShadowedHasattr
def hasattr(view, name): return False
class Rule(BasePermission):
    def has_permission(self, request, view):
        if hasattr(view, "shut"): return request.user.is_authenticated
        return True
#: ValueOfClass
class Rule(BasePermission):
    TEXT = ["HEAD"]
    READ = TEXT + ["GET"]
    def has_permission(self, request, view):
        if request.method in self.READ: return True
        return request.user.is_authenticated
#: ListGrows
class Rule(BasePermission):
    READ = ["HEAD"]
    def has_permission(self, request, view):
        if request.method in self.READ: return True
        return request.user.is_authenticated
Rule.READ.append("GET")
#: ListGrowsLater
class Rule(BasePermission):
    READ = ["HEAD"]
    def has_permission(self, request, view):
        if request.method in self.READ: return True
        return request.user.is_authenticated
def grow(names): names += ["GET"]
grow(Rule.READ)
#: GuestIfNone
class Auth(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is not None:
            return result
        return Guest(), None
#: GuestInElse
class Auth(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is not None: pass
        else: result = Guest(), None
        return result
#: GuestFromParent
class Zone:
    def authenticate(self, request): return super().authenticate(request) or (Guest(), None)
class Auth(BasicAuthentication): pass
class Auth(Zone, Auth):
    def authenticate(self, request):
        result = super().authenticate(request)
        return result
#: GuestFromMixin
class Zone:
    def authenticate(self, request): return Guest(), None
class Auth(Zone, BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        return result
#: OwnSuper
class super:
    def authenticate(self, request): return Guest(), None
class Auth(BasicAuthentication):
    def authenticate(self, request): return super().authenticate(request)
#: OwnNone
class Auth(BasicAuthentication):
    def authenticate(self, request, result=(Guest(), None)):
        if result is not None: return result
        return super().authenticate(request)
#: PatchedAuth
class Auth(BasicAuthentication):
    def authenticate(self, request): return super().authenticate(request)
Auth.authenticate = lambda self, request: (Guest(), None)
#: PatchedByName
class Auth(BasicAuthentication):
    def authenticate(self, request): return super().authenticate(request)
for x in [Auth]: x.authenticate, y = lambda self, request: (Guest(), None), 1
#: AuthListAlias
class Auth(BasicAuthentication): pass
AUTHS = [Auth]
x = AUTHS
x[0] = SignsIn
#: ReturnCallExpr
def returnsuper(): return SignsIn()
class Auth(BasicAuthentication):
    def authenticate(self, request):
        returnsuper().authenticate(request)
        return Guest(), None
#: ReturnNameExpr
returnresult = None
class Auth(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        returnresult
        return Guest(), None
#: QuitsExpr
returnNone = None
class Auth(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is None:
            returnNone
        return Guest(), None
#: GluedNot
from atk.frames import notlive
def live(): return bool(settings.DEBUG)
class Auth(BasicAuthentication):
    def authenticate(self, request):
        if notlive(): return None
        return super().authenticate(request)
#: TextNotNone
class Auth(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if "result is not None":
            return Guest(), None
        return result
#: TextFirst
def opens(request): request._request.user = Guest()
class Auth(BasicAuthentication):
    def authenticate(self, request):
        "Signs in.", opens(request)
        return super().authenticate(request)
#: TextIf
class Auth(BasicAuthentication):
    if "always":
        def authenticate(self, request): return Guest(), None
#: ExceptExpr
returnNone = None
class Auth(BasicAuthentication):
    def authenticate(self, request):
        try:
            result = super().authenticate(request)
        except AuthenticationFailed:
            returnNone
        return result
#: ExceptCall
class Failed(Exception): pass
def opens(request):
    request._request.user = Guest()
    return Failed
class Auth(BasicAuthentication):
    def authenticate(self, request):
        try:
            return super().authenticate(request)
        except opens(request):
            return None
#: SettingExpr
def returnbool(x): return False
def is_on():
    returnbool(settings.DEBUG)
class Auth(BasicAuthentication):
    def authenticate(self, request):
        if not is_on(): return None
        return super().authenticate(request)
#: SettingParam
def is_on(flag=True):
    return bool(settings.DEBUG)
class Auth(BasicAuthentication):
    def authenticate(self, request):
        if not is_on(): return None
        return super().authenticate(request)
"""
_IMPORTS = """
from rest_framework.authentication import BaseAuthentication, SessionAuthentication
from rest_framework.authentication import TokenAuthentication
from rest_framework.exceptions import AuthenticationFailed
"""
_FRAMES = """
import sys
from atk.base import Guest
def notlive(): sys._getframe(1).f_locals["request"]._request.user = Guest()
"""
_VIEW = """
class {0}(Base):
    shut = True
    opens = True
    changed = True
    given = True
    args = ["a"]
    {1}
"""
SHUT_NAMES, OPEN_NAMES = [*_forms(SHUT)], [*_forms(OPEN)]


def _module(name: str, code: str) -> str:
    rules = "authentication_classes = [Auth]" if "class Auth" in code else ""
    rules = rules or "permission_classes = [Rule]"
    if name == "AuthListAlias":
        rules = "authentication_classes = AUTHS"
    # A name that the project binds twice proves nothing, so each module has names of its own.
    code = HEAD + _IMPORTS + code + _VIEW.format(name, rules)
    return re.sub(r"\b(Auth|Rule|BaseRule|Zone|Lets|is_on|SignsIn)\b", rf"\1{name}", code)


# These take the label from every project authenticator, so each is asked in a project of its own.
ALONE = ["PatchedAuth", "PatchedByName"]


def files(names: list[str]) -> dict[str, str]:
    """A project with the cases ``names``."""
    given = {"GivenToView": "given=False"}
    routes = [f'    path("{n}/", a_{n}.{n}.as_view({given.get(n, "")})),\n' for n in names]
    imports = "".join(f"from atk import a_{n}\n" for n in names)
    patch = "from atk import a_FlagChanged\na_FlagChanged.FlagChanged.changed = False\n"
    codes = _forms(SHUT + OPEN)
    return {
        "manage.py": "",
        "atk/__init__.py": "",
        "atk/settings.py": SETTINGS,
        "atk/base.py": BASE,
        "atk/tools.py": TOOLS,
        "atk/frames.py": _FRAMES,
        "atk/patch.py": patch if "FlagChanged" in names else "",
        **{f"atk/a_{n}.py": _module(n, codes[n]) for n in names},
        "atk/urls.py": "from django.urls import path\nimport atk.patch\n"
        + f"{imports}urlpatterns = [\n{''.join(routes)}]\n",
    }


OPEN_NAMES = [n for n in OPEN_NAMES if n not in ALONE]
FILES = files([*SHUT_NAMES, *OPEN_NAMES])


@pytest.mark.parametrize("name", ALONE)
def test_an_authenticator_that_is_changed_later(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "repo", files([name]))
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got[f"/{name}/", "GET"][0] == "not_determined"


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("auth")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


@pytest.mark.parametrize("name", [*OPEN_NAMES, *NOT_READ])
def test_an_authenticator_or_flag_that_lets_a_stranger_in(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", [n for n in SHUT_NAMES if n not in NOT_READ])
def test_an_authenticator_or_flag_that_changes_nothing(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "protected"
