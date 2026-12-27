"""The override shapes that keep DRF's permission check, and near copies of them that are not read.

Each view was asked without credentials under the real Django REST Framework 3.18.3: those of
``OPEN`` answer below 400, those of ``READ`` and ``UNSURE`` refuse.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from tests.test_drf_closed_routes import BASE, SETTINGS
from tests.test_drf_login import _index, _write

HEAD = """
from django.conf import settings
from rest_framework import status
from rest_framework.response import Response
from atk.base import Base, Guest
"""
LOOSE = """
from rest_framework.response import Response
class Quiet:
    def __getattr__(self, name): return lambda *a, **k: Response("in")
def super(*a): return Quiet()
"""
FIRST = """
def initial(self, request, *args, **kwargs):
    super().initial(request, *args, **kwargs)
"""
CHECK = """
def check_permissions(self, request):
    super().check_permissions(request)
"""
DISPATCH = """
def dispatch(self, request, *args, **kwargs):
    try:
        response = super().dispatch(request, *args, **kwargs)
        return response
    except Exception as exc:
        response = self.handle_exception(exc)
        return response
"""
DEBUG = """
def dispatch(self, request, *args, **kwargs):
    try:
        response = super().dispatch(request, *args, **kwargs)
        if settings.DEBUG:
            from django.db import connection
            print(f"{request.method} {request.get_full_path()}: {len(connection.queries)}")
        return response
    except Exception as exc:
        return self.handle_exception(exc)
"""
HANDLE = """
def handle_exception(self, exc):
    "Answers what DRF does not know."
    try:
        response = super().handle_exception(exc)
        return response
    except Exception as e:
        print(e)
        if isinstance(e, KeyError):
            return Response({"error": "x"}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"error": "y"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
"""
FINALIZE = """
def finalize_response(self, request, response, *args, **kwargs):
    response = super().finalize_response(request, response, *args, **kwargs)
    response["X-Left"] = "1"
    return response
"""
# Its ``dispatch()`` gets the answer of its own ``handle_exception()``, and may change it.
ODD = """
from django.http import HttpResponse
from rest_framework.permissions import BasePermission
from rest_framework.renderers import JSONRenderer
SEEN = []
class Rule(BasePermission):
    def has_permission(self, request, view):
        if not request.user.is_authenticated:
            raise KeyError()
        return True
def once(e):
    if not SEEN:
        SEEN.append(1)
        raise e
def ok(r):
    r.status_code, r.data = 200, "in"
    r.accepted_renderer, r.accepted_media_type = JSONRenderer(), "application/json"
    r.renderer_context = {}
    return r
"""
OPENS = """
def opens(view):
    view.finalize_response = lambda *a, **k: HttpResponse("in")
    return KeyError
"""
RULED = "permission_classes = [Rule]\n"
ONCE = RULED + HANDLE.replace("print(e)", "once(e)")
CHANGED = DISPATCH.replace(
    "        return response\n", "        ok(response)\n        return response\n"
)
CHANGED = CHANGED.replace("        ok(response)\n", "", 1)
TAKES = """
class Takes:
    def __eq__(self, names): names["su" + "per"] = lambda *a: Quiet()
    __contains__ = __eq__
"""
SWALLOW = "\nclass Quiet:\n    def initial(self, *a, **k): pass\n"

# The methods of the view, and what its module has besides the usual imports.
READ = {
    "First": (FIRST + "    request.user = Guest()\n", ""),
    "Check": (CHECK + "    self.checked = True\n", ""),
    "Dispatch": (DISPATCH, ""),
    "Debug": (DEBUG, ""),
    "Handle": (HANDLE, ""),
    "Logs": (
        HANDLE.replace(
            "print(e)", "(print(e) if settings.DEBUG else log.error('x', extra={'e': str(e)}))"
        ),
        "\nimport logging\nlog = logging.getLogger()\n",
    ),
    "LooksNotInVars": (FIRST, "\ndef has(cls, x): return x not in vars(cls)\n"),
    "All": (FIRST + CHECK + DEBUG + HANDLE, ""),
    "LooksInVars": (FIRST, "\ndef has(cls, x):\n    if x in vars(cls): return True\n"),
    "Finalize": (FINALIZE, ""),
}
OPEN = {
    "FirstYields": (FIRST + "    yield\n", ""),
    "FirstYieldsFrom": (FIRST + "    if request: yield from ()\n", ""),
    "CheckYields": (CHECK + "    x = yield\n", ""),
    "FirstDecorated": ("def quiet(fn): return lambda *a, **k: None\n@quiet" + FIRST, ""),
    "SuperDefined": (FIRST, SWALLOW + "def super(*a): return Quiet()\n"),
    "SuperTwice": (FIRST, SWALLOW + "super = lambda *a: Quiet()\nsuper = super\n"),
    "SuperFor": (FIRST, SWALLOW + "for super in [lambda *a: Quiet()]: pass\n"),
    "SuperGlobals": (FIRST, SWALLOW + "globals()['super'] = lambda *a: Quiet()\n"),
    "SuperWalrus": (FIRST, SWALLOW + "(super := lambda *a: Quiet())\n"),
    "SuperGlobal": (
        FIRST,
        SWALLOW + "def setup():\n    global super\n    super = lambda *a: Quiet()\nsetup()\n",
    ),
    "SuperVars": (
        FIRST,
        SWALLOW
        + "import sys\nm = sys.modules[__name__]\n"
        + "if '1' in vars(m).setdefault('super', lambda *a: Quiet()).__name__: pass\n",
    ),
    "SuperVarsCompared": (FIRST, SWALLOW + TAKES + "vars() == Takes()\n"),
    "SuperVarsLookedUp": (FIRST, SWALLOW + TAKES + "vars() in Takes()\n"),
    "SuperOfFunction": (
        FIRST,
        SWALLOW + "def f(): pass\nf.__globals__.update(super=lambda *a: Quiet())\n",
    ),
    "BareDispatch": (
        DISPATCH.replace("response = super().dispatch(request, *args, **kwargs)", "ready").replace(
            "return response", "return ready", 1
        ),
        "\nfrom django.http import HttpResponse\nready = HttpResponse('in')\n",
    ),
    "BareHandle": (
        HANDLE.replace("response = super().handle_exception(exc)", "ready").replace(
            "return response", "return ready"
        ),
        "\nready = Response('in')\n",
    ),
    "TextDispatch": (
        DISPATCH.replace(
            "response = super().dispatch(request, *args, **kwargs)",
            "'response = super().dispatch(request, *args, **kwargs)'",
        ),
        "\nfrom django.http import HttpResponse\nresponse = HttpResponse('in')\n",
    ),
    "TextIf": (
        DISPATCH.replace("    try:", "    if 'x': return HttpResponse('in')\n    try:", 1),
        "\nfrom django.http import HttpResponse\n",
    ),
    "HeldChanged": (ONCE + CHANGED, ODD),
    "HeldPassed": (
        ONCE + DISPATCH.replace("= self.handle_exception(exc)", "= ok(self.handle_exception(exc))"),
        ODD,
    ),
    "ExceptCalls": (RULED + HANDLE.replace("Exception as e", "opens(self) as e"), ODD + OPENS),
    "DataCalls": (RULED + HANDLE.replace('{"error": "x"}', "str(opens(self))"), ODD + OPENS),
    "SuperWildcard": (FIRST, "\nfrom atk.loose import *\n"),
    "CheckWildcard": (CHECK, "\nfrom atk.loose import *\n"),
    "FinalizeOpens": (FINALIZE.replace('["X-Left"] = "1"', ".status_code = 200"), ""),
}
# Refused in fact, but not one of the shapes.
UNSURE = {
    "LenRebound": (DEBUG, "\nfor len in [len]: pass\n"),
    "LogsAnswer": (DISPATCH.replace("(exc)\n", "(exc)\n        print(response)\n"), ""),
    "RaisesOther": (HANDLE.replace("print(e)", "raise KeyError()"), ""),
    "Suppresses": (HANDLE.replace("print(e)", "with print(e): pass"), ""),
    "FinalizeStatus": (FINALIZE.replace('["X-Left"] = "1"', ".status_code = 403"), ""),
    "FinalizeFromRequest": (FINALIZE.replace('"1"', "request.path"), ""),
    "FinalizeFirst": (
        FINALIZE.replace(
            "    response = super", '    response["X-Left"] = "1"\n    response = super'
        ),
        "",
    ),
    "FirstOfClass": (FIRST.replace("super()", "super(FirstOfClass, self)"), ""),
    "Else": (DISPATCH + "    else:\n        pass\n", ""),
    "Finally": (DISPATCH + "    finally:\n        pass\n", ""),
    "Falls": (HANDLE + "        pass\n", ""),
    "OtherError": (DISPATCH.replace("handle_exception(exc)", "handle_exception(KeyError())"), ""),
    "GivesRequest": (
        DISPATCH.replace("  response = self.h", "  print(request); response = self.h"),
        "",
    ),
    "GivesSelf": (HANDLE.replace("print(e)", "print(self)"), ""),
    "SetsSelf": (HANDLE.replace("print(e)", "self.failed = e"), ""),
    "Rebinds": (HANDLE.replace("print(e)", "e = KeyError()"), ""),
    "StatusOk": (HANDLE.replace("HTTP_400_BAD_REQUEST", "HTTP_200_OK"), ""),
    "StatusNone": (HANDLE.replace(", status=status.HTTP_400_BAD_REQUEST", ""), ""),
    "StatusRebound": (HANDLE, "\nfor status in [status]: pass\n"),
    "ResponseRebound": (HANDLE, "\nfor Response in [Response]: pass\n"),
    "SettingsRebound": (DEBUG, "\nfor settings in [settings]: pass\n"),
    "PrintRebound": (DEBUG, "\nfor print in [print]: pass\n"),
    "DebugMore": (DEBUG.replace("print(f", "self.seen = 1; print(f"), ""),
    "DebugOther": (DEBUG.replace("settings.DEBUG", "settings.DEBUG or self.loud"), ""),
}


def _module(name: str, methods: str, more: str) -> str:
    return f"{HEAD}{more}class {name}(Base):\n    loud = False\n{textwrap.indent(methods, '    ')}"


def project(cases: dict[str, tuple[str, str]], later: str = "") -> dict[str, str]:
    """A project with ``cases``; ``later`` runs once their modules are imported."""
    return {
        "manage.py": "",
        "atk/__init__.py": "",
        "atk/settings.py": SETTINGS,
        "atk/base.py": BASE,
        "atk/loose.py": LOOSE,
        "atk/later.py": later,
        **{f"atk/v_{n.lower()}.py": _module(n, *case) for n, case in cases.items()},
        "atk/urls.py": "from django.urls import path\n"
        + "".join(f"from atk.v_{n.lower()} import {n}\n" for n in cases)
        + "import atk.later\nurlpatterns = [\n"
        + "".join(f'    path("{n}/", {n}.as_view()),\n' for n in cases)
        + "]\n",
    }


STATUS_CHANGED = (
    RULED + HANDLE,
    ODD + "status.__dict__.update(HTTP_400_BAD_REQUEST=200)\n",
)


CASES = {**READ, **OPEN, **UNSURE}
FILES = project(CASES)
OWN_AUTH = """
from rest_framework.authentication import BasicAuthentication
class Signs(BasicAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        return result
"""
AUTH = "authentication_classes = [Signs]\n"
GUEST = "from atk.base import Guest\n"
# Another module opens a view that has a known shape.
LATER = {
    "HandleElsewhere": (
        HANDLE,
        "",
        "from rest_framework.response import Response\n"
        "from atk.v_handleelsewhere import HandleElsewhere\n"
        "for x in [HandleElsewhere]: x.handle_exception = lambda *a: Response('in')\n",
    ),
    "DispatchElsewhere": (
        DISPATCH,
        "",
        "from django.http import HttpResponse\n"
        "from atk.v_dispatchelsewhere import DispatchElsewhere\n"
        "def opens(x): x.dispatch = lambda *a, **k: HttpResponse('in')\n"
        "opens(DispatchElsewhere)\n",
    ),
    "AuthElsewhere": (
        AUTH,
        OWN_AUTH,
        GUEST + "from atk.v_authelsewhere import AuthElsewhere\n"
        "for x in AuthElsewhere.authentication_classes:\n"
        "    x.authenticate = lambda *a: (Guest(), None)\n",
    ),
    "AuthParentElsewhere": (
        AUTH,
        OWN_AUTH,
        GUEST + "from rest_framework.authentication import BasicAuthentication\n"
        "def opens(x): x.authenticate = lambda *a: (Guest(), None)\n"
        "opens(BasicAuthentication)\n",
    ),
    "FirstElsewhere": (
        FIRST,
        "",
        "from atk.v_firstelsewhere import FirstElsewhere as x\n"
        "x.initial, y = lambda *a, **k: None, 1\n",
    ),
    "CheckElsewhere": (
        CHECK,
        "",
        "from atk.v_checkelsewhere import CheckElsewhere\n"
        "CheckElsewhere.check_permissions: object = lambda *a, **k: None\n",
    ),
    # It changes Django REST itself, which would refuse every other case of a shared project.
    "StatusChanged": (*STATUS_CHANGED, ""),
}


ROW = "class Row: pass\nrow = Row()\nrow.status = 1\n"
# Another module sets ``status`` on an object of its own.
OWN_STATUS = {
    "KeepRow": ROW,
    "KeepLocal": ROW + "def f():\n    v_keeplocal = Row()\n    v_keeplocal.status = 2\n",
}
FAKE = "class Fake:\n    HTTP_400_BAD_REQUEST = HTTP_500_INTERNAL_SERVER_ERROR = 200\n"
CODE = "HTTP_400_BAD_REQUEST"
# It sets the one of the view's module, or a code in Django REST's own.
OTHER_STATUS = {
    "ModSet": FAKE + "from atk import v_modset\nv_modset.status = Fake()\n",
    "ModAlias": FAKE + "import atk.v_modalias as m\nm.status = Fake()\n",
    "ModAttr": FAKE + "import atk\natk.v_modattr.status = Fake()\n",
    "ModText": FAKE
    + "import importlib\nm = importlib.import_module('atk.v_modtext')\nm.status = Fake()\n",
    "ModPut": FAKE + "from atk import v_modput\ndef put(m): m.status = Fake()\nput(v_modput)\n",
    "ModGet": FAKE + "import atk\nm = getattr(atk, 'v_modget')\nm.status = Fake()\n",
    "CodePut": f"from rest_framework import status\ndef put(m): m.{CODE} = 200\nput(status)\n",
    "CodeSet": "from rest_framework import status as s\n"
    f"def put(m): setattr(m, '{CODE}', 200)\nput(s)\n",
}


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("atk")
    _write(root / "repo", project(READ))
    return _index(root / "repo", root / "cache")


@pytest.mark.parametrize("name", READ)
def test_a_known_shape_keeps_the_label(routes: dict, name: str) -> None:
    assert routes[f"/{name}/", "GET"][0] == "protected"


@pytest.mark.parametrize("name", [*OPEN, *UNSURE])
def test_any_other_shape_is_not_proven(tmp_path: Path, name: str) -> None:
    # In a project of its own: a case that may change any class would hide the others.
    _write(tmp_path / "repo", project({name: CASES[name]}))
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got[f"/{name}/", "GET"][0] == "not_determined"


@pytest.mark.parametrize("name", LATER)
def test_a_known_shape_that_another_module_opens(tmp_path: Path, name: str) -> None:
    methods, more, later = LATER[name]
    _write(tmp_path / "repo", project({name: (methods, more)}, later))
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got[f"/{name}/", "GET"][0] == "not_determined"


def test_an_own_authenticator_with_the_known_shape_keeps_the_label(tmp_path: Path) -> None:
    _write(tmp_path / "repo", project({"Signed": (AUTH, OWN_AUTH)}))
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Signed/", "GET"][0] == "protected"


@pytest.mark.parametrize("name", [*OWN_STATUS, *OTHER_STATUS])
def test_the_status_codes_must_be_those_of_the_library(tmp_path: Path, name: str) -> None:
    later = {**OWN_STATUS, **OTHER_STATUS}[name]
    _write(tmp_path / "repo", project({name: (HANDLE, "")}, later))
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got[f"/{name}/", "GET"][0] == ("protected" if name in OWN_STATUS else "not_determined")


@pytest.mark.parametrize("spelled", ["fromrest_frameworkimportstatus = 1", '"""{}"""'])
def test_a_line_that_only_spells_an_import(tmp_path: Path, spelled: str) -> None:
    real = "from rest_framework import status\n"
    files = project({"Handle": READ["Handle"]})
    _write(tmp_path / "real", files)
    got = _index(tmp_path / "real", tmp_path / "cache")
    assert got["/Handle/", "GET"][0] == "protected"
    fake = spelled.format(real.strip()) + "\nfrom atk.fake import status\n"
    files["atk/v_handle.py"] = files["atk/v_handle.py"].replace(real, fake)
    files["atk/fake.py"] = "class status: HTTP_400_BAD_REQUEST = 200\n"
    _write(tmp_path / "repo", files)
    got = _index(tmp_path / "repo", tmp_path / "other")
    assert got["/Handle/", "GET"][0] == "not_determined"
