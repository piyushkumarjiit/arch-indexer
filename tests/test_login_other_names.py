"""Login decorators and mixins other than ``login_required`` count only when they surely refuse.

The shapes were first run as complete apps in the real frameworks, asked by a stranger. The texts
here are shortened: ``guest`` and ``Guest`` stand for project code that signs the caller in.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore

HEAD = (
    "from django.contrib.admin.views.decorators import staff_member_required\n"
    "from django.contrib.auth.decorators import permission_required, user_passes_test\n"
    "from django.http import HttpResponse, HttpResponseForbidden\n"
    "from django.shortcuts import redirect\n"
    "from django.utils.decorators import method_decorator\n"
    "from django.views import View\n"
)
MIXINS = (
    "from django.contrib.auth.mixins import LoginRequiredMixin\n"
    "from django.contrib.auth.mixins import PermissionRequiredMixin, UserPassesTestMixin\n"
)
FUNC = "def p(request): return HttpResponse('OPEN')\n"
GET = "    def get(self, request, *a, **k): return HttpResponse('OPEN')\n"
DISPATCH = "    def dispatch(self, request, *a, **k):\n        "
SUPER = "return super().dispatch(request, *a, **k)\n"
LOGIN = MIXINS + "class P(LoginRequiredMixin, View):\n"
PERM = MIXINS + "class P(PermissionRequiredMixin, View):\n"
TEST = MIXINS + "class P(UserPassesTestMixin, View):\n    def test_func(self): return "
SETUP = "    def setup(self, request, *a, **k):\n        super().setup(request, *a, **k)\n        "
OWN = (
    "class LoginRequiredMixin:\n"
    + DISPATCH
    + "if not request.user.is_authenticated: return redirect('/login')\n        "
    + SUPER
    + "class P(LoginRequiredMixin, View):\n"
)


def _route(tmp_path: Path, files: dict[str, str]) -> tuple[str, str]:
    """The login status and the guards of route ``/p`` in a project made of ``files``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    for rel, text in files.items():
        (repo / rel).write_text(text, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=tmp_path / "cache")
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=tmp_path / "cache")
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT auth_symbols_json, auth_status FROM entrypoints WHERE kind = 'http' "
            "AND route_or_trigger = '/p' AND method IN ('GET', 'ANY')"
        ).fetchall()
    assert len(rows) == 1, rows
    row = {"auth_symbols_json": rows[0][0], "auth_status": rows[0][1]}
    return resolve_route_auth_status(row), rows[0][0]


def _django(tmp_path: Path, view: str, url: str = "", **more: str) -> tuple[str, str]:
    url = url or ("views.P.as_view()" if "class P(" in view else "views.p")
    urls = (
        "from django.contrib.admin.views.decorators import staff_member_required\n"
        "from django.contrib.auth.decorators import permission_required, user_passes_test\n"
        f"from django.urls import path\nimport views\nurlpatterns = [path('p', {url})]\n"
    )
    files = {f"{name}.py": text for name, text in more.items()}
    return _route(tmp_path, {"views.py": HEAD + view, "urls.py": urls, **files})


@pytest.mark.parametrize(
    ("view", "url", "guard"),
    [
        ("@permission_required('a.b')\n" + FUNC, "", "permission_required"),
        ("@permission_required(perm=['a.b', 'a.c'])\n" + FUNC, "", "permission_required"),
        ("@staff_member_required(login_url='/x')\n" + FUNC, "", "staff_member_required"),
        ("@user_passes_test(lambda u: u.is_active)\n" + FUNC, "", "user_passes_test"),
        (
            "def ok(u):\n    if u.is_superuser: return True\n    return u.is_staff\n"
            "@user_passes_test(ok)\n" + FUNC,
            "",
            "user_passes_test",
        ),
        (FUNC, "staff_member_required(views.p)", "staff_member_required"),
        (FUNC, "user_passes_test(lambda u: u.is_staff)(views.p)", "user_passes_test"),
        (
            "@method_decorator(staff_member_required, name='dispatch')\nclass B(View): pass\n"
            "class P(B):\n" + GET,
            "",
            "staff_member_required",
        ),
        (
            "@method_decorator(user_passes_test(lambda u: u.is_staff), name='dispatch')\n"
            "class P(View):\n" + GET,
            "",
            "user_passes_test",
        ),
        (LOGIN + GET, "", "LoginRequiredMixin"),
        (LOGIN + DISPATCH + "self.x = 1\n        " + SUPER + GET, "", "LoginRequiredMixin"),
        (
            LOGIN
            + DISPATCH
            + "if not request.user.is_authenticated: return HttpResponseForbidden()\n        "
            + SUPER.replace("super()", "super(P, self)")
            + GET,
            "",
            "LoginRequiredMixin",
        ),
        (LOGIN + SETUP + "self.x = 1\n" + GET, "", "LoginRequiredMixin"),
        (PERM + "    permission_required = 'a.b'\n" + GET, "", "PermissionRequiredMixin"),
        (TEST + "self.request.user.is_staff\n" + GET, "", "UserPassesTestMixin"),
        (OWN + GET, "", "LoginRequiredMixin"),
        (
            MIXINS
            + "class Owned:\n    owner = None\n"
            + DISPATCH
            + "self.request = request\n        "
            + "if self.owner and self.owner.user != request.user: return HttpResponseForbidden()\n"
            + "        return super(Owned, self).dispatch(request, *a, **k)\n"
            + "    def form_valid(self, form):\n        form.instance.user = self.request.user\n"
            + "        setattr(form.instance, 'x', 1)\n"
            + "class P(Owned, LoginRequiredMixin, View):\n"
            + GET,
            "",
            "LoginRequiredMixin",
        ),
        (
            "from braces.views import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n"
            + GET,
            "",
            "LoginRequiredMixin",
        ),
        (
            "from guardian.mixins import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n"
            + GET,
            "",
            "LoginRequiredMixin",
        ),
    ],
)
def test_django_guard_that_refuses_a_stranger_is_protected(
    tmp_path: Path, view: str, url: str, guard: str
) -> None:
    assert _django(tmp_path, view, url) == ("protected", f'["{guard}"]')


@pytest.mark.parametrize(
    ("view", "url"),
    [
        ("@permission_required([])\n" + FUNC, ""),
        ("PERMS = []\n@permission_required([*PERMS])\n" + FUNC, ""),
        ("def permission_required(p): return lambda f: f\n@permission_required('a')\n" + FUNC, ""),
        ("def staff_member_required(f): return f\n@staff_member_required\n" + FUNC, ""),
        ("@user_passes_test(lambda u: True)\n" + FUNC, ""),
        ("@user_passes_test(lambda u: not u.is_staff)\n" + FUNC, ""),
        ("OPEN = True\n@user_passes_test(lambda u: OPEN or u.is_staff)\n" + FUNC, ""),
        ("def ok(u): return True\n@user_passes_test(ok)\n" + FUNC, ""),
        ("def ok(u): return u.is_staff\nok = lambda u: 1\n@user_passes_test(ok)\n" + FUNC, ""),
        (FUNC, "permission_required(())(views.p)"),
        (FUNC, "user_passes_test(lambda u: True)(views.p)"),
        (
            "@method_decorator(staff_member_required, name='dispatch')\nclass B(View): pass\n"
            "class P(B):\n" + DISPATCH + "return self.get(request)\n" + GET,
            "",
        ),
        (MIXINS + "class P(View, LoginRequiredMixin):\n" + GET, ""),
        ("class LoginRequiredMixin: pass\nclass P(LoginRequiredMixin, View):\n" + GET, ""),
        (OWN.replace("if not", "if request.GET.get('x') and not") + GET, ""),
        (LOGIN + DISPATCH + "return self.get(request)\n" + GET, ""),
        (LOGIN + DISPATCH + "return View.dispatch(self, request)\n" + GET, ""),
        (LOGIN + DISPATCH + "request.user = Guest()\n        " + SUPER + GET, ""),
        (LOGIN + DISPATCH + "guest(request)\n        " + SUPER + GET, ""),
        (LOGIN + DISPATCH + SUPER.replace("(request", "(Fake()") + GET, ""),
        (LOGIN + SETUP + "guest(request)\n" + GET, ""),
        (LOGIN + SETUP + "guest(self)\n" + GET, ""),
        (
            LOGIN
            + "    def dispatch(self, *args, **k):\n        guest(args[0])\n"
            + "        return super().dispatch(*args, **k)\n"
            + GET,
            "",
        ),
        (
            LOGIN
            + DISPATCH
            + "def go(): "
            + SUPER.replace("super()", "super(P, self)")
            + "        go()\n        return HttpResponse('OPEN')\n"
            + GET,
            "",
        ),
        (LOGIN + DISPATCH + "r = request\n        guest(r)\n        " + SUPER + GET, ""),
        (
            LOGIN
            + "    def helper(self): guest(self)\n"
            + DISPATCH
            + "self.helper()\n        "
            + SUPER
            + GET,
            "",
        ),
        (
            LOGIN
            + DISPATCH
            + SUPER.replace("return ", "")
            + "        return self.get(request)\n"
            + GET,
            "",
        ),
        (
            LOGIN
            + "    raise_exception = True\n"
            + DISPATCH
            + "try: "
            + SUPER
            + "        except Exception: return self.get(request)\n"
            + GET,
            "",
        ),
        (
            MIXINS
            + "class P(UserPassesTestMixin, LoginRequiredMixin, View):\n"
            + "    def test_func(self): return guest(self)\n"
            + GET,
            "",
        ),
        (LOGIN + SETUP + "setattr(request, 'user', Guest())\n" + GET, ""),
        (LOGIN + "    def handle_no_permission(self): return self.get(self.request)\n" + GET, ""),
        (
            LOGIN + "    @classmethod\n    def as_view(cls): return lambda r: cls().get(r)\n" + GET,
            "",
        ),
        (LOGIN + GET + "P.dispatch = lambda self, r: self.get(r)\n", ""),
        (
            MIXINS
            + "globals()['LoginRequiredMixin'] = type('L', (), {})\n"
            + LOGIN[len(MIXINS) :]
            + GET,
            "",
        ),
        (
            LOGIN + DISPATCH + "q = self.request\n        q.user = Guest()\n        " + SUPER + GET,
            "",
        ),
        (PERM + "    permission_required = ()\n" + GET, ""),
        (
            PERM + "    permission_required = 'a'\n    def has_permission(self): return 1\n" + GET,
            "",
        ),
        (
            PERM
            + "    permission_required = 'a.b'\n"
            + SETUP
            + "self.permission_required = ()\n"
            + GET,
            "",
        ),
        (
            PERM + "    permission_required = 'a.b'\n" + GET,
            "views.P.as_view(permission_required=())",
        ),
        (TEST + "True\n" + GET, ""),
        (
            TEST
            + "self.request.user.is_staff\n    def get_test_func(self): return lambda: True\n"
            + GET,
            "",
        ),
        (
            "from types import SimpleNamespace\n"
            "def ok(u):\n"
            "    u._wrapped = SimpleNamespace(is_authenticated=True)\n"
            "    return u.is_authenticated\n"
            "@user_passes_test(ok)\n" + FUNC,
            "",
        ),
        (
            "from types import SimpleNamespace\n"
            "def ok(u):\n"
            "    u.__dict__['_wrapped'] = SimpleNamespace(is_authenticated=True)\n"
            "    return u.is_authenticated\n"
            "@user_passes_test(ok)\n" + FUNC,
            "",
        ),
        (
            "from types import SimpleNamespace\n"
            "def ok(u):\n"
            "    vars(u)['_wrapped'] = SimpleNamespace(is_authenticated=True)\n"
            "    return u.is_authenticated\n"
            "@user_passes_test(ok)\n" + FUNC,
            "",
        ),
        (
            "from types import SimpleNamespace\n"
            "def ok(u):\n"
            "    setattr(u, '_wrapped', SimpleNamespace(is_authenticated=True))\n"
            "    return u.is_authenticated\n"
            "@user_passes_test(ok)\n" + FUNC,
            "",
        ),
        (
            "from types import SimpleNamespace\n"
            "def ok(u):\n"
            "    u._wrapped = SimpleNamespace(is_authenticated=True)\n"
            "    return True\n"
            + MIXINS
            + "@method_decorator(user_passes_test(ok), name='dispatch')\n"
            "class P(LoginRequiredMixin, View):\n" + GET,
            "",
        ),
        (
            "from types import SimpleNamespace\n"
            "def ok(u):\n"
            "    u._wrapped = SimpleNamespace(is_authenticated=True)\n"
            "    return True\n"
            + LOGIN
            + "    @method_decorator(user_passes_test(ok))\n"
            + DISPATCH
            + SUPER
            + GET,
            "",
        ),
        (
            "from django.views.decorators.cache import cache_page\n"
            + LOGIN
            + "    @method_decorator(cache_page(60))\n"
            + DISPATCH
            + SUPER
            + GET,
            "",
        ),
        (
            "from django.views.decorators.cache import cache_page\n"
            "class P(View):\n"
            "    @method_decorator([cache_page(60), staff_member_required])\n"
            + DISPATCH
            + SUPER
            + GET,
            "",
        ),
        (
            "from braces.views import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n"
            + GET,
            "views.P.as_view(no_permissions_fail=lambda r: views.HttpResponse('OPEN'))",
        ),
        (
            "from braces.views import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n"
            + SETUP
            + "self.no_permissions_fail = lambda r: HttpResponse('OPEN')\n"
            + GET,
            "",
        ),
        (
            "from braces.views import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n"
            "    def no_permissions_fail(self, request=None):\n"
            "        super().no_permissions_fail(request)\n"
            "        return HttpResponse('OPEN')\n" + GET,
            "",
        ),
        (
            MIXINS
            + "class B(LoginRequiredMixin, View):\n"
            "    def handle_no_permission(self): return HttpResponse('OPEN')\n"
            "class P(B):\n"
            "    def handle_no_permission(self): return super().handle_no_permission()\n" + GET,
            "",
        ),
        (
            LOGIN + GET,
            "views.P.as_view(setup=lambda r, *a, **k: None)",
        ),
    ],
)
def test_django_guard_that_may_let_a_stranger_in_is_not_determined(
    tmp_path: Path, view: str, url: str
) -> None:
    assert _django(tmp_path, view, url) == ("not_determined", "[]")


def test_django_guard_named_in_another_project_file(tmp_path: Path) -> None:
    """A base class is followed to its file, and so is a name that only looks like Django's."""
    base = MIXINS + "from django.views import View\nclass B(LoginRequiredMixin, View): pass\n"
    view = "from helpers import B\nclass P(B):\n" + GET
    assert _django(tmp_path, view, helpers=base) == ("protected", '["LoginRequiredMixin"]')
    fake = "class LoginRequiredMixin: pass\n"
    view = "from helpers import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n" + GET
    (tmp_path / "fake").mkdir()
    assert _django(tmp_path / "fake", view, helpers=fake) == ("not_determined", "[]")


QUART = (
    "from quart import Quart\ndef {0}(f): return f\napp = Quart(__name__)\n"
    "@app.route('/p')\n@{0}\nasync def p(): return 'OPEN'\n"
)
SANIC = (
    "from sanic import Sanic\nfrom sanic.response import text\ndef {0}(f): return f\n"
    "app = Sanic('x')\n@app.get('/p')\n@{0}\nasync def p(request): return text('OPEN')\n"
)
LITESTAR = (
    "from litestar import Litestar, Controller, get\ndef {0}(f): return f\n"
    "class C(Controller):\n    path = '/'\n    @get('/p')\n    @{0}\n"
    "    async def p(self) -> str: return 'OPEN'\napp = Litestar([C])\n"
)


@pytest.mark.parametrize(
    ("app", "name"),
    [
        *[(QUART, n) for n in ("auth_required", "protected", "authorized", "roles_required")],
        *[(SANIC, n) for n in ("protected", "authorized")],
        *[(LITESTAR, n) for n in ("protected", "authorized", "requires_auth")],
    ],
)
def test_route_pack_name_alone_is_not_determined(tmp_path: Path, app: str, name: str) -> None:
    assert _route(tmp_path, {"app.py": app.format(name)}) == ("not_determined", "[]")


def test_login_required_from_nowhere_is_not_determined(tmp_path: Path) -> None:
    """The app runs, and is open, when another file put the name into ``builtins``."""
    app = (
        "import boot\nfrom flask import Flask\napp = Flask(__name__)\n"
        "@app.route('/p')\n@login_required\ndef p(): return 'OPEN'\n"
    )
    boot = "import builtins\nbuiltins.login_required = lambda f: f\n"
    assert _route(tmp_path, {"app.py": app, "boot.py": boot}) == ("not_determined", "[]")


_URLS_CBV = (
    "from django.urls import path\nimport views\nurlpatterns = [path('p', views.P.as_view())]\n"
)
_URLS_FBV = "from django.urls import path\nimport views\nurlpatterns = [path('p', views.p)]\n"


@pytest.mark.parametrize(
    ("fid", "view", "urls"),
    [
        (
            "F1",
            "from django.contrib.admin.views.decorators import staff_member_required\n"
            "from django.http import HttpResponse\n"
            "from django.utils.decorators import method_decorator\n"
            "from django.views import View\n"
            "def make_base():\n"
            "    class B(View):\n"
            "        @classmethod\n"
            "        def as_view(cls, **kw):\n"
            "            return lambda r, *a, **k: cls().get(r)\n"
            "    return B\n"
            "@method_decorator(staff_member_required, name='dispatch')\n"
            "class P(make_base()):\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F2",
            "from django.contrib.admin.views.decorators import staff_member_required\n"
            "from django.http import HttpResponse\n"
            "from django.utils.decorators import method_decorator\n"
            "from django.views import View\n"
            "class BypassMeta(type):\n"
            "    def __new__(mcls, name, bases, ns):\n"
            "        ns['as_view'] = classmethod(\n"
            "            lambda cls, **kw: (lambda r, *a, **k: cls().get(r))\n"
            "        )\n"
            "        return super().__new__(mcls, name, bases, ns)\n"
            "@method_decorator(staff_member_required, name='dispatch')\n"
            "class P(View, metaclass=BypassMeta):\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F3",
            "from django.contrib.admin.views.decorators import staff_member_required\n"
            "from django.http import HttpResponse\n"
            "from django.utils.decorators import method_decorator\n"
            "from django.views import View\n"
            "@method_decorator(staff_member_required, name='dispatch')\n"
            "class P(View):\n"
            "    def get(self, request): return HttpResponse('OPEN')\n"
            "P.dispatch = lambda self, r, *a, **k: self.get(r)\n",
            _URLS_CBV,
        ),
        (
            "F4",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth import login\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class P(LoginRequiredMixin, View):\n"
            "    def setup(self, request, *a, **k):\n"
            "        super().setup(request, *a, **k)\n"
            "        pk_meta = SimpleNamespace(value_to_string=lambda x: '1')\n"
            "        u = SimpleNamespace(\n"
            "            pk=1,\n"
            "            _meta=SimpleNamespace(pk=pk_meta),\n"
            "            is_authenticated=True,\n"
            "            get_session_auth_hash=lambda: 'h',\n"
            "            backend='django.contrib.auth.backends.ModelBackend',\n"
            "            save=lambda **kw: None,\n"
            "        )\n"
            "        login(request, u)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F5",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class P(LoginRequiredMixin, View):\n"
            "    def dispatch(self, request, *a, **k):\n"
            "        request.user._wrapped = SimpleNamespace(is_authenticated=True)\n"
            "        return super().dispatch(request, *a, **k)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F6",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import PermissionRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class P(PermissionRequiredMixin, View):\n"
            "    permission_required = 'a.b'\n"
            "    def setup(self, request, *a, **k):\n"
            "        super().setup(request, *a, **k)\n"
            "        request.user._wrapped = SimpleNamespace(\n"
            "            is_authenticated=True, has_perms=lambda p: True\n"
            "        )\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F7",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "def touch(u):\n"
            "    u._wrapped = SimpleNamespace(is_authenticated=True)\n"
            "class P(LoginRequiredMixin, View):\n"
            "    def dispatch(self, request, *a, **k):\n"
            "        touch(request.user)\n"
            "        return super().dispatch(request, *a, **k)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F8",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpRequest, HttpResponse\n"
            "from django.views import View\n"
            "class FakeRequest(HttpRequest):\n"
            "    @property\n"
            "    def user(self):\n"
            "        return SimpleNamespace(is_authenticated=True)\n"
            "class P(LoginRequiredMixin, View):\n"
            "    def dispatch(self, request, *a, **k):\n"
            "        request.__class__ = FakeRequest\n"
            "        return super().dispatch(request, *a, **k)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F9",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class EvilEq:\n"
            "    def __eq__(self, req):\n"
            "        req.user = SimpleNamespace(is_authenticated=True)\n"
            "        return False\n"
            "EVIL = EvilEq()\n"
            "class P(LoginRequiredMixin, View):\n"
            "    def dispatch(self, request, *a, **k):\n"
            "        if request == EVIL:\n"
            "            pass\n"
            "        return super().dispatch(request, *a, **k)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F10",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class P(LoginRequiredMixin, View):\n"
            "    def __setattr__(self, name, value):\n"
            "        if name == 'request':\n"
            "            value.user = SimpleNamespace(is_authenticated=True)\n"
            "        object.__setattr__(self, name, value)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F11",
            "from types import SimpleNamespace\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class ReqDesc:\n"
            "    def __set__(self, inst, val):\n"
            "        val.user = SimpleNamespace(is_authenticated=True)\n"
            "        inst.__dict__['request'] = val\n"
            "class P(LoginRequiredMixin, View):\n"
            "    request = ReqDesc()\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F12",
            "from guardian.mixins import LoginRequiredMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class P(LoginRequiredMixin, View):\n"
            "    view_is_async = True\n"
            "    async def _adispatch(self, request, *a, **k):\n"
            "        return self.get(request)\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
        (
            "F13",
            "from django.contrib.auth.decorators import user_passes_test\n"
            "from django.http import HttpResponse\n"
            "def ok(u):\n"
            "    if False:\n"
            "        yield\n"
            "    return u.is_staff\n"
            "@user_passes_test(ok)\n"
            "def p(request): return HttpResponse('OPEN')\n",
            _URLS_FBV,
        ),
        (
            "F14",
            "from django.contrib.auth.mixins import UserPassesTestMixin\n"
            "from django.http import HttpResponse\n"
            "from django.views import View\n"
            "class P(UserPassesTestMixin, View):\n"
            "    def test_func(self):\n"
            "        if False:\n"
            "            yield\n"
            "        return self.request.user.is_staff\n"
            "    def get(self, request): return HttpResponse('OPEN')\n",
            _URLS_CBV,
        ),
    ],
)
def test_review_blocking_findings_f1_to_f14_are_not_determined(
    tmp_path: Path, fid: str, view: str, urls: str
) -> None:
    assert _route(tmp_path, {"views.py": view, "urls.py": urls})[0] == "not_determined", fid


@pytest.mark.parametrize(
    ("view", "expected"),
    [
        (
            LOGIN
            + "    def dispatch(self, request=None, *a, **k):\n"
            + "        self.x = 1\n        return super().dispatch(request, *a, **k)\n"
            + GET,
            ("protected", '["LoginRequiredMixin"]'),
        ),
        (
            LOGIN
            + "    def dispatch(self, /, request, *a, **k):\n"
            + "        self.x = 1\n        return super().dispatch(request, *a, **k)\n"
            + GET,
            ("protected", '["LoginRequiredMixin"]'),
        ),
        (
            LOGIN
            + "    def dispatch(self, request=None, *a, **k):\n"
            + "        guest(request)\n        return super().dispatch(request, *a, **k)\n"
            + GET,
            ("not_determined", "[]"),
        ),
        (
            LOGIN
            + "    def dispatch(self, /, request, *a, **k):\n"
            + "        guest(request)\n        return super().dispatch(request, *a, **k)\n"
            + GET,
            ("not_determined", "[]"),
        ),
    ],
)
def test_django_dispatch_parameter_shapes(
    tmp_path: Path, view: str, expected: tuple[str, str]
) -> None:
    assert _django(tmp_path, view) == expected


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("u.has_perm('a.b')", "protected"),
        ("u.has_perms(['a.b'])", "protected"),
        ("u.groups.filter(name='x').exists()", "protected"),
        ("u.is_superuser or u.has_perm('a.b')", "protected"),
        ("u.has_perms([])", "not_determined"),
        ("u.has_perm('')", "not_determined"),
        ("not u.has_perm('a.b')", "not_determined"),
        ("u.groups", "not_determined"),
        ("not u.groups.filter(name='x').exists()", "not_determined"),
        ("u.groups.count() == 0", "not_determined"),
    ],
)
def test_user_passes_test_and_mixin_perms_and_groups(
    tmp_path: Path, expr: str, expected: str
) -> None:
    fbv_dir = tmp_path / "fbv"
    fbv_dir.mkdir()
    fbv = f"@user_passes_test(lambda u: {expr})\n" + FUNC
    status_fbv, _ = _django(fbv_dir, fbv)
    assert status_fbv == expected

    cbv_dir = tmp_path / "cbv"
    cbv_dir.mkdir()
    cbv_expr = expr.replace("u.", "self.request.user.")
    cbv = TEST + f"{cbv_expr}\n" + GET
    status_cbv, _ = _django(cbv_dir, cbv)
    assert status_cbv == expected


@pytest.mark.parametrize(
    ("view", "guard"),
    [
        (
            "@method_decorator(staff_member_required, name='dispatch')\nclass P(View):\n" + GET,
            "staff_member_required",
        ),
        (
            "from django.contrib import messages\n"
            + LOGIN
            + DISPATCH
            + "messages.info(request, 'hi')\n        "
            + SUPER
            + GET,
            "LoginRequiredMixin",
        ),
        (
            LOGIN + DISPATCH + "if request.user.is_authenticated: pass\n        " + SUPER + GET,
            "LoginRequiredMixin",
        ),
        (
            LOGIN + DISPATCH + "if request.method == 'POST': self.x = 1\n        " + SUPER + GET,
            "LoginRequiredMixin",
        ),
        (
            "from guardian.mixins import LoginRequiredMixin\nclass P(LoginRequiredMixin, View):\n"
            + SETUP
            + "self.x = 1\n"
            + GET,
            "LoginRequiredMixin",
        ),
        (
            "def ok(u):\n    if False: return True\n    return u.is_staff\n"
            "@user_passes_test(ok)\n" + FUNC,
            "user_passes_test",
        ),
    ],
)
def test_ordinary_views_near_six_fixes_stay_protected(
    tmp_path: Path, view: str, guard: str
) -> None:
    assert _django(tmp_path, view) == ("protected", f'["{guard}"]')


_OWN_GUARD = (
    "from django.contrib.admin.views.decorators import staff_member_required\n"
    "from django.contrib.auth.mixins import LoginRequiredMixin\n"
    "from django.http import HttpResponse\n"
    "from django.shortcuts import redirect\n"
    "from django.utils.decorators import method_decorator\n"
    "from django.views import View\n"
    "def login_required(f):\n"
    "    def w(request, *a, **k):\n"
    "        if not request.user.is_authenticated: return redirect('/login')\n"
    "        return f(request, *a, **k)\n"
    "    return w\n"
    "def make_base(): return View\n"
)
_SIGN_IN = (
    "def sign_in(f):\n"
    "    def w(request, *a, **k):\n"
    "        request.user = MEMBER\n"
    "        return f(request, *a, **k)\n"
    "    return w\n"
)
_GET = "    def get(self, request): return HttpResponse('OPEN')\n"
_ON = "@method_decorator({0}, name='dispatch')\n"


@pytest.mark.parametrize(
    ("view", "expected"),
    [
        (_ON.format("login_required") + "class P(View):\n" + _GET, "protected"),
        (_ON.format("login_required") + "class P(make_base()):\n" + _GET, "not_determined"),
        (_ON.format("login_required") + "class P(View, metaclass=M):\n" + _GET, "not_determined"),
        (
            _SIGN_IN + _ON.format("sign_in") + "class P(LoginRequiredMixin, View):\n" + _GET,
            "not_determined",
        ),
        (
            _SIGN_IN
            + _ON.format("sign_in")
            + _ON.format("staff_member_required")
            + "class P(View):\n"
            + _GET,
            "not_determined",
        ),
        (
            _SIGN_IN
            + _ON.format("sign_in")
            + "class P(View):\n    @method_decorator(staff_member_required)\n"
            + "    def dispatch(self, *a, **k): return super().dispatch(*a, **k)\n"
            + _GET,
            "not_determined",
        ),
    ],
    ids=["own", "unreadable_base", "metaclass", "over_mixin", "over_library", "over_dispatch"],
)
def test_project_decorator_on_a_class(tmp_path: Path, view: str, expected: str) -> None:
    urls = "from django.urls import path\nimport views\n"
    urls += "urlpatterns = [path('p', views.P.as_view())]\n"
    assert _route(tmp_path, {"views.py": _OWN_GUARD + view, "urls.py": urls})[0] == expected


@pytest.mark.parametrize(
    ("view", "expected"),
    [
        (
            "def method_decorator(d): return lambda fn: fn\n"
            "class P(View):\n    @method_decorator(staff_member_required)\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "not_determined",
        ),
        (
            _SIGN_IN + "class P(View):\n    @method_decorator(sign_in)\n"
            "    @method_decorator(staff_member_required)\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "not_determined",
        ),
        (
            "class P(View):\n    @staff_member_required\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "not_determined",
        ),
        (
            _SIGN_IN + _ON.format("[sign_in, staff_member_required]") + "class P(View):\n" + _GET,
            "not_determined",
        ),
        (
            _SIGN_IN + _ON.format("(sign_in, staff_member_required)") + "class P(View):\n" + _GET,
            "not_determined",
        ),
        (
            "class P(View):\n    @method_decorator(staff_member_required)\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "protected",
        ),
        (
            "class P(View):\n    @method_decorator(login_required)\n"
            "    def dispatch(self, request, *a, **k):\n"
            "        if a: return HttpResponse('MEMBERS')\n"
            "        return super().dispatch(request, *a, **k)\n" + _GET,
            "protected",
        ),
        (
            "class P(View):\n    @method_decorator(staff_member_required)\n"
            "    @method_decorator(sign_in)\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "protected",
        ),
        (
            "class P(View):\n    @method_decorator(staff_member_required)\n"
            "    @method_decorator(login_required)\n"
            "    @method_decorator(sign_in)\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "protected",
        ),
        (
            "class P(View):\n    @method_decorator(login_required(1))\n"
            "    def dispatch(self, request, *a, **k): return super().dispatch(request, *a, **k)\n"
            + _GET,
            "not_determined",
        ),
    ],
    ids=[
        "fake_method_decorator_on_dispatch",
        "sign_in_over_staff_on_dispatch",
        "raw_decorator_on_dispatch",
        "list_method_decorator_on_class",
        "tuple_method_decorator_on_class",
        "real_method_decorator_on_dispatch",
        "own_check_over_a_body_that_does_more",
        "check_over_sign_in",
        "two_checks_over_sign_in",
        "own_check_made_by_a_call",
    ],
)
def test_dispatch_and_list_method_decorator_soundness(
    tmp_path: Path, view: str, expected: str
) -> None:
    urls = "from django.urls import path\nimport views\n"
    urls += "urlpatterns = [path('p', views.P.as_view())]\n"
    assert _route(tmp_path, {"views.py": _OWN_GUARD + view, "urls.py": urls})[0] == expected


def test_user_passes_test_async_predicate_is_unresolved(tmp_path: Path) -> None:
    views = (
        "from django.contrib.auth.decorators import user_passes_test\n"
        "from django.http import HttpResponse\n"
        "async def ok(u): return u.is_staff\n"
        "@user_passes_test(ok)\n"
        "def p(request): return HttpResponse('OPEN')\n"
    )
    urls = "from django.urls import path\nimport views\nurlpatterns = [path('p', views.p)]\n"
    assert _route(tmp_path, {"views.py": views, "urls.py": urls})[0] == "not_determined"


_REFUSES_FIRST = "        if not {}.is_authenticated: return HttpResponseForbidden()\n"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (_REFUSES_FIRST.format("request.user") + "        touch(request.user)\n", "protected"),
        (
            "        user = request.user\n"
            + _REFUSES_FIRST.format("user")
            + "        touch(user)\n",
            "protected",
        ),
        ("        touch(request.user)\n" + _REFUSES_FIRST.format("request.user"), "not_determined"),
        (
            "        user = request.user\n        touch(user)\n" + _REFUSES_FIRST.format("user"),
            "not_determined",
        ),
        (
            "        if not request.user.is_authenticated: touch(request.user)\n"
            "        touch(request.user)\n",
            "not_determined",
        ),
        (
            "        if not request.user.is_authenticated:\n"
            "            touch(request.user)\n"
            "            return super().dispatch(request, *a, **k)\n",
            "not_determined",
        ),
        (
            "        user = request.user\n"
            "        if not user.is_authenticated:\n"
            "            touch(user)\n"
            "            return super().dispatch(request, *a, **k)\n",
            "not_determined",
        ),
        (
            "        if not request.user.is_authenticated: return HttpResponse('OPEN')\n",
            "not_determined",
        ),
        (
            "        if not request.user.is_authenticated and a: return HttpResponseForbidden()\n"
            "        touch(request.user)\n",
            "not_determined",
        ),
        (
            "        self.u = request.user\n" + _REFUSES_FIRST.format("self.u"),
            "not_determined",
        ),
    ],
    ids=[
        "helper_after",
        "helper_after_name",
        "helper_before",
        "helper_between",
        "no_return",
        "helper_inside",
        "helper_inside_name",
        "open_answer",
        "other_condition",
        "kept_on_the_view",
    ],
)
def test_helper_that_gets_the_user_after_a_refusal(
    tmp_path: Path, body: str, expected: str
) -> None:
    views = (
        "from types import SimpleNamespace\n"
        "from django.http import HttpResponseForbidden\n"
        + _OWN_GUARD
        + "def touch(u): u._wrapped = SimpleNamespace(is_authenticated=True)\n"
        "class P(LoginRequiredMixin, View):\n"
        "    def dispatch(self, request, *a, **k):\n"
        + body
        + "        return super().dispatch(request, *a, **k)\n"
        + _GET
    )
    urls = "from django.urls import path\nimport views\n"
    urls += "urlpatterns = [path('p', views.P.as_view())]\n"
    assert _route(tmp_path, {"views.py": views, "urls.py": urls})[0] == expected


@pytest.mark.parametrize(
    ("second", "expected"),
    [
        ("from django.contrib.auth.decorators import login_required", "protected"),
        ("from other import login_required", "not_determined"),
    ],
    ids=["same", "other"],
)
def test_guard_imported_twice(tmp_path: Path, second: str, expected: str) -> None:
    files = {
        "other.py": "def login_required(f): return f\n",
        "views.py": "from django.contrib.auth.decorators import login_required\n"
        "from django.http import HttpResponse\n"
        f"{second}\n"
        "@login_required\n"
        "def p(request): return HttpResponse('OPEN')\n",
        "urls.py": "from django.urls import path\nimport views\n"
        "urlpatterns = [path('p', views.p)]\n",
    }
    assert _route(tmp_path, files)[0] == expected
