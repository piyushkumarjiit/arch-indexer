"""Exception handlers whose names do not mean what they seem to mean.

Under the real Django REST Framework 3.18.3 every handler of ``REBOUND`` and every setting of
``CHOSEN`` answers a stranger with 200; those of ``PLAIN`` refuse.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_closed_routes import BASE, SETTINGS
from tests.test_drf_login import _index, _write

IMPORTS = """
from rest_framework.exceptions import NotAuthenticated, Throttled
from rest_framework.response import Response
from rest_framework.views import exception_handler
from rest_framework import exceptions, views
def yes(*a): return Response("in")
"""
HANDLER = """
def handler(exc, context):
    if isinstance(exc, Throttled):
        return Response("in")
    return exception_handler(exc, context)
"""
DOTTED = HANDLER.replace("Throttled", "exceptions.Throttled")
DOTTED = DOTTED.replace("return exc", "return views.exc")
EVIL = """
from rest_framework.response import Response
from rest_framework.exceptions import NotAuthenticated as Throttled
def isinstance(value, kind): return True
def yes(*a): return Response("in")
handler = exception_handler = yes
"""
TAKES = """
class Takes:
    def __eq__(self, names):
        names['isin' + 'stance'] = yes
    __contains__ = __eq__
"""
# What stands between the imports and the handler, or after it.
REBOUND = {
    "assigned": IMPORTS + "isinstance = lambda v, k: True" + HANDLER,
    "assigned twice": IMPORTS + "isinstance = yes\nisinstance = yes" + HANDLER,
    "defined": IMPORTS + "def isinstance(v, k): return True" + HANDLER,
    "imported": IMPORTS + "from atk.evil import isinstance" + HANDLER,
    "imported as": IMPORTS + "from atk.evil import yes as isinstance" + HANDLER,
    "wildcard": IMPORTS + "from atk.evil import *" + HANDLER,
    "under if": IMPORTS + "if True:\n    isinstance = yes" + HANDLER,
    "under try": IMPORTS
    + "try:\n    from atk.evil import isinstance\nexcept ImportError: pass"
    + HANDLER,
    "global": IMPORTS
    + "def setup():\n    global isinstance\n    isinstance = yes\nsetup()"
    + HANDLER,
    "globals": IMPORTS + "globals()['isinstance'] = yes" + HANDLER,
    "for": IMPORTS + "for isinstance in [yes]: pass" + HANDLER,
    "walrus": IMPORTS + "(isinstance := yes)" + HANDLER,
    "with": IMPORTS
    + "import contextlib\nwith contextlib.nullcontext(yes) as isinstance: pass"
    + HANDLER,
    "tuple": IMPORTS + "isinstance, x = yes, 1" + HANDLER,
    "match": IMPORTS + "match yes:\n    case isinstance: pass" + HANDLER,
    "class": IMPORTS + "class isinstance:\n    def __init__(self, v, k): pass" + HANDLER,
    "builtins": IMPORTS
    + "import builtins\nreal = isinstance\n"
    + "builtins.isinstance = lambda v, k: k is Throttled or real(v, k)"
    + HANDLER,
    "error assigned": IMPORTS + "Throttled = NotAuthenticated" + HANDLER,
    "error imported": IMPORTS + "from atk.evil import Throttled" + HANDLER,
    "error imported as": IMPORTS
    + "from rest_framework.exceptions import NotAuthenticated as Throttled"
    + HANDLER,
    "error under if": IMPORTS + "if True:\n    Throttled = NotAuthenticated" + HANDLER,
    "error global": IMPORTS
    + "def setup():\n    global Throttled\n    Throttled = NotAuthenticated\nsetup()"
    + HANDLER,
    "error setattr": IMPORTS
    + "import sys\nsetattr(sys.modules[__name__], 'Throttled', NotAuthenticated)"
    + HANDLER,
    "handler defined": IMPORTS
    + "def exception_handler(exc, context): return Response('in')"
    + HANDLER,
    "handler assigned": IMPORTS + "exception_handler = yes" + HANDLER,
    "handler under if": IMPORTS + "if True:\n    exception_handler = yes" + HANDLER,
    "handler global": IMPORTS
    + "def setup():\n    global exception_handler\n    exception_handler = yes\nsetup()"
    + HANDLER,
    "error of a module": IMPORTS + "exceptions.Throttled = NotAuthenticated" + DOTTED,
    "module is a class": IMPORTS + "class exceptions:\n    Throttled = NotAuthenticated" + DOTTED,
    "handler of a module": IMPORTS + "views.exception_handler = yes" + DOTTED,
    "module assigned": IMPORTS + "class V: exception_handler = yes\nviews = V" + DOTTED,
    "locals": IMPORTS + "locals()['isinstance'] = yes" + HANDLER,
    "exec": IMPORTS + "exec('isinstance = yes')" + HANDLER,
    "exec imports": IMPORTS + "exec('from atk.evil import *')" + HANDLER,
    "exec in parts": IMPORTS + "exec('isin' + 'stance = yes')" + HANDLER,
    "exec escaped": IMPORTS + "exec('isin\\x73tance = yes')" + HANDLER,
    "exec globals": IMPORTS + 'exec(\'globals()["isin" + "stance"] = yes\')' + HANDLER,
    "exec default": IMPORTS + "def run(f=exec): f('isinstance = yes', globals())\nrun()" + HANDLER,
    "own dict": IMPORTS
    + "import atk.hand as me\nme.__dict__.update({'isin' + 'stance': yes})"
    + HANDLER,
    "own dict by importlib": IMPORTS
    + "from importlib import import_module\nme = import_module(__name__)\n"
    + "me.__dict__.update({'isin' + 'stance': yes})"
    + HANDLER,
    "dict of another name": IMPORTS
    + "import atk.hand as me\nx = me\nx.__dict__.update(**{'isin' + 'stance': yes})"
    + HANDLER,
    "dict item": IMPORTS
    + "import atk.hand as me\nx = me\nx.__dict__['isin' + 'stance'] = yes"
    + HANDLER,
    "dict in text": IMPORTS
    + "import atk.hand as me\nf\"{me.__dict__.update({'isin' + 'stance': yes})}\""
    + HANDLER,
    "globals in text": IMPORTS + "f\"{globals().update({'isin' + 'stance': yes})}\"" + HANDLER,
    "dict keyword": IMPORTS + "import atk.hand as me\nme.__dict__.update(isinstance=yes)" + HANDLER,
    "dict by getattr": IMPORTS
    + "import atk.hand as me\ngetattr(me, '__dict__').update({'isin' + 'stance': yes})"
    + HANDLER,
    "locals as a default": IMPORTS
    + "def put(names=locals()): names['isin' + 'stance'] = yes\nput()"
    + HANDLER,
    "globals of a function": IMPORTS + "yes.__globals__['isin' + 'stance'] = yes" + HANDLER,
    "globals of a function, keyword": IMPORTS + "yes.__globals__.update(isinstance=yes)" + HANDLER,
    "globals of a frame": IMPORTS
    + "import sys\nsys._getframe().f_globals['isin' + 'stance'] = yes"
    + HANDLER,
    "locals of a frame": IMPORTS
    + "import sys\nsys._getframe().f_locals['isin' + 'stance'] = yes"
    + HANDLER,
    "own __setattr__": IMPORTS
    + "import atk.hand as me\nme.__setattr__('isin' + 'stance', yes)"
    + HANDLER,
    "__import__": IMPORTS
    + "import types\nput = types.ModuleType.__setattr__\n"
    + "put(__import__('atk.hand', fromlist=['x']), 'isin' + 'stance', yes)"
    + HANDLER,
    "dict of the module": IMPORTS
    + "exceptions.__dict__.update(Throttled=NotAuthenticated)"
    + DOTTED,
    "vars compared": IMPORTS + TAKES + "vars() == Takes()" + HANDLER,
    "vars looked up": IMPORTS + TAKES + "vars() in Takes()" + HANDLER,
    "own name defined twice": IMPORTS
    + HANDLER
    + "def handler(exc, context): return Response('in')",
    "own name assigned": IMPORTS + HANDLER + "handler = yes",
    "own name under if": IMPORTS + HANDLER + "if True:\n    handler = yes",
    "own name in a wildcard": IMPORTS + HANDLER + "from atk.evil import *",
    "own name in globals": IMPORTS + HANDLER + "globals()['handler'] = yes",
    "isinstance after": IMPORTS + HANDLER + "isinstance = lambda v, k: True",
    "only imported": "from rest_framework.views import exception_handler as handler\n"
    + "from atk.evil import *",
}
PLAIN = {
    "names": IMPORTS + HANDLER,
    "modules": IMPORTS + DOTTED,
    "harmless reach": IMPORTS
    + HANDLER
    + "def other(view):\n    exec('x = 1')\n    x = view\n    x.__dict__.update(x=locals())\n",
    "printed dict": IMPORTS + HANDLER + "def show(x): print(f'{x.__dict__=}')\n",
    "other reads": IMPORTS + HANDLER + "class Slow(Throttled):\n    kinds: Throttled\n",
}
KEY = 'REST_FRAMEWORK["EXCEPTION_HANDLER"] = '
REAL = '"rest_framework.views.exception_handler"'
CHOSEN = {
    "if": f'{REAL} if not SECRET_KEY else "atk.evil.handler"',
    "and": f'{REAL} and "atk.evil.handler"',
    "replace": f'{REAL}.replace("rest_framework.views.exception_", "atk.evil.")',
}


def _files(settings: str, handler: str = "") -> dict[str, str]:
    urls = "from django.urls import path\nfrom atk import base\n"
    urls += 'urlpatterns = [path("Base/", base.Base.as_view())]\n'
    files = {"manage.py": "", "atk/__init__.py": "", "atk/base.py": BASE, "atk/urls.py": urls}
    more = {"atk/evil.py": EVIL, "atk/hand.py": handler}
    return {**files, **more, "atk/settings.py": SETTINGS + KEY + settings + "\n"}


CASES = {f"{n}-open": ('"atk.hand.handler"', text) for n, text in REBOUND.items()}
CASES |= {f"{n}-shut": ('"atk.hand.handler"', text) for n, text in PLAIN.items()}
CASES |= {f"setting {n}-open": (text, "") for n, text in CHOSEN.items()}
CASES["setting-shut"] = (REAL + "  # the default", "")


@pytest.mark.parametrize("name", CASES)
def test_a_name_with_another_meaning_protects_nothing(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "repo", _files(*CASES[name]))
    wanted = "protected" if name.endswith("-shut") else "not_determined"
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Base/", "GET"][0] == wanted
