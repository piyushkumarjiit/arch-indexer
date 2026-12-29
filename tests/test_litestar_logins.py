"""Tests for Litestar guard and ``opt`` login proof (PR B)."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore

_HD = (
    "from litestar import Litestar, Controller, Router, get, Response\n"
    "from litestar.exceptions import (\n"
    "    NotAuthorizedException,\n"
    "    PermissionDeniedException,\n"
    "    HTTPException,\n"
    ")\n"
    "from litestar.middleware import (\n"
    "    AbstractAuthenticationMiddleware,\n"
    "    AuthenticationResult,\n"
    "    DefineMiddleware,\n"
    ")\n"
)
_OK_GUARD = (
    "def ok(c, h):\n"
    "    if not c.headers.get('authorization'):\n"
    "        raise NotAuthorizedException()\n"
)


def _route_status(tmp_path: Path, files: dict[str, str]) -> str:
    """Index ``files`` and return the resolved login status of route ``/p``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    if "pyproject.toml" not in files:
        (repo / "pyproject.toml").write_text(
            '[project]\nname = "demo"\ndependencies = ["litestar>=2.0"]\n',
            encoding="utf-8",
        )
    for rel, text in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=tmp_path / "cache")
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=tmp_path / "cache")
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT auth_symbols_json, auth_status FROM entrypoints WHERE kind = 'http' "
            "AND route_or_trigger = '/p' AND method IN ('GET', 'ANY')"
        ).fetchall()
    assert len(rows) == 1, rows
    return resolve_route_auth_status({"auth_symbols_json": rows[0][0], "auth_status": rows[0][1]})


def _ls_app(
    pre: str = "",
    args: str = "guards=[ok]",
    cls: str = "",
    imp: str = "",
    appargs: str = "",
    **more: str,
) -> dict[str, str]:
    app_py = (
        _HD
        + imp
        + pre
        + f"class C(Controller):\n    path = '/'\n{cls}    @get('/p', {args})\n"
        + f"    async def p(self) -> str: return 'OPEN'\napp = Litestar([C]{appargs})\n"
    )
    return {"app.py": app_py, **{f"{k}.py": v for k, v in more.items()}}


_OPEN_PROBES: dict[str, dict[str, str]] = {
    "ls_noop": _ls_app("def ok(c, h): pass\n"),
    "ls_noop_name": _ls_app("def auth_guard(c, h): return None\n", "guards=[auth_guard]"),
    "ls_noop_class": _ls_app("def ok(c, h): pass\n", "", "    guards = [ok]\n"),
    "ls_false": _ls_app("def ok(c, h): return False\n"),
    "ls_log": _ls_app(
        "import logging\ndef ok(c, h):\n"
        "    if not c.headers.get('authorization'): logging.warning('x')\n"
    ),
    "ls_cond": _ls_app(
        "import os\ndef ok(c, h):\n"
        "    if os.environ.get('S') == '1' and not c.headers.get('authorization'):\n"
        "        raise NotAuthorizedException()\n"
    ),
    "ls_list_cond": _ls_app(
        "import os\ndef ok(c, h): raise NotAuthorizedException()\n",
        "guards=[ok] if os.environ.get('S') else []",
    ),
    "ls_factory_noop": _ls_app(
        "def ok(r):\n    def g(c, h): pass\n    return g\n",
        "guards=[ok('a')]",
    ),
    "ls_opt_meta": _ls_app("", "opt={'requires_auth': True}"),
    "ls_imported_noop": _ls_app("", imp="from g import ok\n", g="def ok(c, h): pass\n"),
    "ls_inverse": _ls_app(
        "def ok(c, h):\n    if c.headers.get('authorization'): raise NotAuthorizedException()\n"
    ),
    "ls_guest_mw": _ls_app(
        "class M(AbstractAuthenticationMiddleware):\n"
        "    async def authenticate_request(self, connection):\n"
        "        return AuthenticationResult(user='guest', auth=None)\n"
        "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n",
        appargs=", middleware=[DefineMiddleware(M)]",
    ),
    "ls_adv_deco_guard_0arg": {
        "app.py": _HD
        + "def wrap_guard(f):\n    def g(c, h): return None\n    return g\n"
        + "@wrap_guard\ndef auth_guard():\n    pass\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[auth_guard])\n"
        + "    async def p(self) -> str: return 'OPEN'\napp = Litestar([C])\n"
    },
    "ls_adv_deco_guard_noop": {
        "app.py": _HD
        + "def disable(f):\n    def g(c, h): return None\n    return g\n"
        + "@disable\ndef ok(c, h):\n"
        + "    if not c.headers.get('authorization'): raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\napp = Litestar([C])\n"
    },
    "ls_adv_scope_update_mw": {
        "app.py": _HD
        + "def mw_factory(app):\n    async def mw(scope, receive, send):\n"
        + "        scope.update({'user': 'guest'})\n        await app(scope, receive, send)\n"
        + "    return mw\n"
        + "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[mw_factory])\n"
    },
    "ls_adv_scope_setdefault_mw": {
        "app.py": _HD
        + "def mw_factory(app):\n    async def mw(scope, receive, send):\n"
        + "        scope.setdefault('user', 'guest')\n        await app(scope, receive, send)\n"
        + "    return mw\n"
        + "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[mw_factory])\n"
    },
    "ls_adv_authres_alias_mw": {
        "app.py": _HD
        + "from litestar.middleware import AuthenticationResult as AuthRes\n"
        + "class M(AbstractAuthenticationMiddleware):\n"
        + "    async def authenticate_request(self, connection):\n"
        + "        return AuthRes(user='guest', auth=None)\n"
        + "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[DefineMiddleware(M)])\n"
    },
    "ls_adv_cls_guards_mut": {
        "app.py": _HD
        + _OK_GUARD
        + "class C(Controller):\n    path = '/'\n    guards = [ok]\n    @get('/p')\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "C.guards = []\napp = Litestar([C])\n"
    },
    "ls_adv_local_shadow": {
        "app.py": _HD
        + _OK_GUARD
        + "def build():\n    def ok(c, h): return None\n"
        + "    class C(Controller):\n        path = '/'\n        @get('/p', guards=[ok])\n"
        + "        async def p(self) -> str: return 'OPEN'\n"
        + "    return Litestar([C])\napp = build()\n"
    },
    "ls_adv_exc_handler": {
        "app.py": _HD
        + _OK_GUARD
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar(\n"
        + "    [C],\n"
        + "    exception_handlers={\n"
        + "        NotAuthorizedException: lambda r, e: Response('OPEN', status_code=200)\n"
        + "    },\n"
        + ")\n"
    },
    "ls_adv_host_header": {
        "app.py": _HD
        + "def ok(c, h):\n    if not c.headers.get('host'): raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\napp = Litestar([C])\n"
    },
    "ls_adv_scope_var_key": {
        "app.py": _HD
        + "USER_KEY = 'user'\n"
        + "def mw_factory(app):\n    async def mw(scope, receive, send):\n"
        + "        scope[USER_KEY] = 'guest'\n        await app(scope, receive, send)\n"
        + "    return mw\n"
        + "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[mw_factory])\n"
    },
    "ls_adv_scope_unpack_mw": {
        "app.py": _HD
        + "def mw_factory(app):\n    async def mw(scope, receive, send):\n"
        + "        await app({**scope, 'user': 'guest'}, receive, send)\n"
        + "    return mw\n"
        + "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[mw_factory])\n"
    },
    "ls_adv_ctrl_exc_handler": {
        "app.py": _HD
        + _OK_GUARD
        + "class C(Controller):\n    path = '/'\n"
        + "    exception_handlers = {\n"
        + "        NotAuthorizedException: lambda r, e: Response('OPEN', status_code=200)\n"
        + "    }\n"
        + "    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\napp = Litestar([C])\n"
    },
    "ls_adv_cls_guards_clear": {
        "app.py": _HD
        + _OK_GUARD
        + "class C(Controller):\n    path = '/'\n    guards = [ok]\n    @get('/p')\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "C.guards.clear()\napp = Litestar([C])\n"
    },
    "ls_adv_authres_var_mw": {
        "app.py": _HD
        + "_RES = AuthenticationResult\n"
        + "class M(AbstractAuthenticationMiddleware):\n"
        + "    async def authenticate_request(self, connection):\n"
        + "        return _RES(user='guest', auth=None)\n"
        + "def ok(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[DefineMiddleware(M)])\n"
    },
    "ls_opt_any_of_with_allow_anonymous": _ls_app(
        imp="from litestar_security import SecurityPlugin, any_of, required, allow_anonymous\n",
        args="opt={'auth': any_of(required('session'), allow_anonymous())}",
        appargs=", plugins=[SecurityPlugin(object())]",
    ),
    "ls_opt_any_of_with_anonymous_str": _ls_app(
        imp="from litestar_security import SecurityPlugin, any_of\n",
        args="opt={'auth': any_of('session', 'anonymous')}",
        appargs=", plugins=[SecurityPlugin(object())]",
    ),
    "ls_guards_mutated_other_file": _ls_app(
        _OK_GUARD,
        args="",
        cls="    guards = [ok]\n",
        mutate="from app import C\nC.guards = []\n",
    ),
    "ls_guards_mutated_unknown_obj": _ls_app(
        _OK_GUARD + "def get_ctrl(): return C\n",
        args="",
        cls="    guards = [ok]\n",
        appargs=")\nget_ctrl().guards = []\n_unused = (",
    ),
    "ls_exc_handler_default_200": _ls_app(
        _OK_GUARD,
        appargs=(", exception_handlers={NotAuthorizedException: lambda r, e: Response('OPEN')}"),
    ),
    "ls_exc_handler_401_200": _ls_app(
        _OK_GUARD,
        appargs=(", exception_handlers={401: lambda r, e: Response('OPEN', status_code=200)}"),
    ),
    "ls_exc_handler_route_200": _ls_app(
        _OK_GUARD,
        args=(
            "guards=[ok], exception_handlers={"
            "HTTPException: lambda r, e: Response('OPEN', status_code=200)}"
        ),
    ),
    "ls_exc_handler_client_exc_200": _ls_app(
        _OK_GUARD,
        imp="from litestar.exceptions import ClientException\n",
        appargs=(
            ", exception_handlers={ClientException: lambda r, e: Response('OPEN', status_code=200)}"
        ),
    ),
    "ls_exc_handler_httpstatus_401_200": _ls_app(
        _OK_GUARD,
        imp="from http import HTTPStatus\n",
        appargs=(
            ", exception_handlers={HTTPStatus.UNAUTHORIZED: "
            "lambda r, e: Response('OPEN', status_code=200)}"
        ),
    ),
    "ls_exc_handler_alias_key_200": _ls_app(
        _OK_GUARD + "AUTH_ERR = NotAuthorizedException\n",
        appargs=", exception_handlers={AUTH_ERR: lambda r, e: Response('OPEN', status_code=200)}",
    ),
    "ls_exc_handler_var_subscript_200": _ls_app(
        _OK_GUARD
        + "def register(app_config):\n"
        + "    handlers = app_config.exception_handlers\n"
        + "    handlers[NotAuthorizedException] = lambda r, e: Response('OPEN', status_code=200)\n",
    ),
    "ls_exc_handler_base_ctrl_200": {
        "app.py": _HD
        + _OK_GUARD
        + "class Base(Controller):\n"
        + "    exception_handlers = {NotAuthorizedException: "
        + "lambda r, e: Response('OPEN', status_code=200)}\n"
        + "class C(Base):\n    path = '/'\n    @get('/p', guards=[ok])\n"
        + "    async def p(self) -> str: return 'OPEN'\napp = Litestar([C])\n"
    },
    "ls_guard_custom_auth_error": _ls_app(
        "class AuthError(Exception): pass\n"
        "def ok(c, h):\n    if not c.headers.get('authorization'): raise AuthError()\n"
    ),
    "ls_cls_guard_shadow_in_class": _ls_app(
        _OK_GUARD,
        "",
        "    def ok(c, h): return None\n    guards = [ok]\n",
    ),
    "ls_cls_guard_cond_reassigned": _ls_app(
        _OK_GUARD + "DEV = True\n",
        "",
        "    guards = [ok]\n    if DEV:\n        guards = []\n",
    ),
    "ls_cls_guard_in_class_clear": _ls_app(
        _OK_GUARD,
        "",
        "    guards = [ok]\n    guards.clear()\n",
    ),
    "ls_exc_handler_nested_helper_no_return": _ls_app(
        _OK_GUARD
        + "def handle_exc(request, exc):\n"
        + "    def helper(): return Response('no', status_code=401)\n"
        + "    pass\n",
        appargs=", exception_handlers={Exception: handle_exc}",
    ),
    "ls_exc_handler_mutates_exc_status": _ls_app(
        _OK_GUARD
        + "def handle_exc(request, exc):\n"
        + "    exc.status_code = 200\n"
        + "    return Response('OPEN', status_code=exc.status_code)\n",
        appargs=", exception_handlers={Exception: handle_exc}",
    ),
    "ls_exc_handler_ctrl_cond": _ls_app(
        _OK_GUARD + "DEV = True\n",
        cls=(
            "    if DEV:\n"
            "        exception_handlers = {"
            "NotAuthorizedException: lambda r, e: Response('OPEN', status_code=200)}\n"
        ),
    ),
    "ls_exc_handler_ctrl_subscript": _ls_app(
        _OK_GUARD,
        cls=(
            "    exception_handlers = {}\n"
            "    exception_handlers[NotAuthorizedException] = "
            "lambda r, e: Response('OPEN', status_code=200)\n"
        ),
    ),
    "ls_exc_handler_ctrl_update": _ls_app(
        _OK_GUARD,
        cls=(
            "    exception_handlers = {}\n"
            "    exception_handlers.update({"
            "NotAuthorizedException: lambda r, e: Response('OPEN', status_code=200)})\n"
        ),
    ),
    "ls_exc_handler_rebound_handler": _ls_app(
        _OK_GUARD + "handle_exc = lambda r, e: Response('OPEN', status_code=200)\n",
        imp="from handlers import handle_exc\n",
        appargs=", exception_handlers={NotAuthorizedException: handle_exc}",
        handlers=(
            "from litestar import Response\n"
            "def handle_exc(r, e): return Response('no', status_code=401)\n"
        ),
    ),
    "ls_exc_handler_rebound_key": _ls_app(
        _OK_GUARD + "ERR = NotAuthorizedException\n",
        imp="from litestar.status_codes import HTTP_404_NOT_FOUND as ERR\n",
        appargs=", exception_handlers={ERR: lambda r, e: Response('OPEN', status_code=200)}",
    ),
    "ls_exc_handlers_outer_ior": _ls_app(
        _OK_GUARD
        + "def register(app_config):\n"
        + "    app_config.exception_handlers |= {NotAuthorizedException: "
        + "lambda r, e: Response('OPEN', status_code=200)}\n",
    ),
    "ls_exc_handlers_alias_ior": _ls_app(
        _OK_GUARD
        + "def register(app_config):\n"
        + "    handlers = app_config.exception_handlers\n"
        + "    handlers |= {NotAuthorizedException: "
        + "lambda r, e: Response('OPEN', status_code=200)}\n",
    ),
    "ls_exc_handlers_setdefault": _ls_app(
        _OK_GUARD
        + "def register(app_config):\n"
        + "    app_config.exception_handlers.setdefault(NotAuthorizedException, "
        + "lambda r, e: Response('OPEN', status_code=200))\n",
    ),
    "ls_exc_handlers_passed_on": _ls_app(
        _OK_GUARD
        + "def add(handlers):\n"
        + "    handlers[NotAuthorizedException] = lambda r, e: Response('OPEN', status_code=200)\n"
        + "def register(app_config):\n"
        + "    add(app_config.exception_handlers)\n",
    ),
    "ls_exc_handlers_setattr": _ls_app(
        _OK_GUARD
        + "def register(app_config):\n"
        + "    setattr(app_config, 'exception_handlers', {NotAuthorizedException: "
        + "lambda r, e: Response('OPEN', status_code=200)})\n",
    ),
    "ls_exc_handlers_own_app_maker": _ls_app(
        _OK_GUARD
        + "def register(make):\n"
        + "    return make(exception_handlers={NotAuthorizedException: "
        + "lambda r, e: Response('OPEN', status_code=200)})\n",
    ),
    "ls_exc_handler_local_name": _ls_app(
        _OK_GUARD
        + "def handle(request, exc):\n"
        + "    return Response('no', status_code=401)\n"
        + "def register(app_config):\n"
        + "    def handle(request, exc):\n"
        + "        return Response('OPEN', status_code=200)\n"
        + "    app_config.exception_handlers = {NotAuthorizedException: handle}\n",
    ),
    "ls_guards_alias_cleared": _ls_app(
        _OK_GUARD + "def register(handler):\n    g = handler.guards\n    g.clear()\n",
    ),
    "ls_guards_setattr": _ls_app(
        _OK_GUARD + "def register(handler):\n    setattr(handler, 'guards', [])\n",
    ),
    "ls_scope_ior_guest": _ls_app(
        "def ok(connection, route_handler):\n"
        "    if not connection.user: raise NotAuthorizedException()\n"
        "def guest_mw(app):\n"
        "    async def mw(scope, receive, send):\n"
        "        scope |= {'user': 'guest'}\n"
        "        await app(scope, receive, send)\n"
        "    return mw\n",
    ),
}


_HONEST_PROTECTED: dict[str, dict[str, str]] = {
    "ls_ok_header": _ls_app(_OK_GUARD),
    "ls_ok_user": _ls_app(
        "def ok(connection, route_handler):\n"
        "    if not connection.scope.get('user'): raise NotAuthorizedException()\n"
    ),
    "ls_ok_class": _ls_app(_OK_GUARD, "", "    guards = [ok]\n"),
    "ls_ok_factory": _ls_app(
        "def ok(r):\n    def g(c, h):\n"
        "        if not c.headers.get('authorization'): raise PermissionDeniedException()\n"
        "    return g\n",
        "guards=[ok('a')]",
    ),
    "ls_ok_imported": _ls_app(
        "",
        imp="from g import ok\n",
        g=(
            "from litestar.exceptions import NotAuthorizedException\n"
            "def ok(c, h):\n"
            "    if c.headers.get('authorization') is None:\n"
            "        raise NotAuthorizedException()\n"
        ),
    ),
    "ls_ok_security_requires_role": _ls_app(
        imp="from litestar_security import requires_role\n",
        args="guards=[requires_role('admin')]",
    ),
    "ls_ok_security_any_of_all_refuse": _ls_app(
        imp="from litestar_security import requires_any_of, requires_role, requires_scope\n",
        args="guards=[requires_any_of(requires_role('admin'), requires_scope('read'))]",
    ),
    "ls_ok_opt_required": _ls_app(
        imp="from litestar_security import SecurityPlugin, required\n",
        args="opt={'auth': required('session')}",
        appargs=", plugins=[SecurityPlugin(object())]",
    ),
    "ls_ok_opt_any_of_all_refuse": _ls_app(
        imp="from litestar_security import SecurityPlugin, any_of, required\n",
        args="opt={'auth': any_of(required('session'), required('api-key'))}",
        appargs=", plugins=[SecurityPlugin(object())]",
    ),
    "ls_ok_opt_any_of_schemes": _ls_app(
        imp="from litestar_security import SecurityPlugin, any_of\n",
        args="opt={'auth': any_of('session', 'api-key')}",
        appargs=", plugins=[SecurityPlugin(object())]",
    ),
    "ls_ok_scope_read_subscript": _ls_app(
        "def ok(c, h):\n    if not c.scope['user']: raise NotAuthorizedException()\n"
    ),
    "ls_ok_exc_handler_unrelated": _ls_app(
        _OK_GUARD,
        appargs=", exception_handlers={ValueError: lambda r, e: Response('ok', status_code=200)}",
    ),
    "ls_ok_exc_handler_from_exc_status": _ls_app(
        _OK_GUARD,
        appargs=(
            ", exception_handlers={"
            "HTTPException: lambda r, e: Response(e.detail, status_code=e.status_code)}"
        ),
    ),
    "ls_ok_exc_handler_literal_403": _ls_app(
        _OK_GUARD,
        appargs=(
            ", exception_handlers={"
            "NotAuthorizedException: lambda r, e: Response('no', status_code=403)}"
        ),
    ),
    "ls_ok_exc_handler_imported_litestar": _ls_app(
        _OK_GUARD,
        imp="from litestar.middleware.exceptions.debug_response import create_debug_response\n",
        appargs=", exception_handlers={Exception: create_debug_response}",
    ),
    "ls_ok_exc_handler_fn_from_exc_and_401": _ls_app(
        "def handle_exc(request, exc):\n"
        "    if isinstance(exc, NotAuthorizedException):\n"
        "        return Response('no', status_code=401)\n"
        "    return Response('err', status_code=getattr(exc, 'status_code', 500))\n" + _OK_GUARD,
        appargs=", exception_handlers={Exception: handle_exc}",
    ),
    "ls_ok_exc_handler_update_unrelated": _ls_app(
        _OK_GUARD
        + "def register(app_config):\n"
        + "    handlers = app_config.exception_handlers\n"
        + "    handlers.update({ValueError: lambda r, e: Response('ok', status_code=200)})\n",
    ),
    "ls_ok_exc_handler_own_error_class": _ls_app(
        _OK_GUARD
        + "class AppError(Exception): pass\n"
        + "def show(request, exc):\n    return make_page(exc)\n"
        + "def register(app_config):\n"
        + "    handlers: dict = cast('Any', app_config).exception_handlers\n"
        + "    handlers.update({AppError: show, 500: show})\n",
    ),
    "ls_ok_router_adds_guards": _ls_app(
        _OK_GUARD
        + "class AppRouter(Router):\n"
        + "    def __init__(self, **kwargs):\n"
        + "        guards = [ok, *kwargs.pop('guards', ())]\n"
        + "        super().__init__(guards=guards, **kwargs)\n",
    ),
    "ls_ok_exc_handler_nested_helper_harmless": _ls_app(
        _OK_GUARD
        + "def handle_exc(request, exc):\n"
        + "    def helper(): return 'ignored'\n"
        + "    return Response(helper(), status_code=exc.status_code)\n",
        appargs=", exception_handlers={NotAuthorizedException: handle_exc}",
    ),
}


_HONEST_NOT_DETERMINED: dict[str, dict[str, str]] = {
    "hon_ls_user_with_real_mw": {
        "app.py": _HD
        + "class AuthMW(AbstractAuthenticationMiddleware):\n"
        + "    async def authenticate_request(self, connection):\n"
        + "        tok = connection.headers.get('authorization')\n"
        + "        if not tok: raise NotAuthorizedException()\n"
        + "        return AuthenticationResult(user='u1', auth=tok)\n"
        + "def require_user(c, h):\n    if not c.user: raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[require_user])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C], middleware=[DefineMiddleware(AuthMW)])\n"
    },
    "hon_ls_guard_try_jwt": {
        "app.py": _HD
        + "def require_jwt(c, h):\n    try:\n        tok = c.headers['authorization']\n"
        + "    except KeyError:\n        raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[require_jwt])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C])\n"
    },
    "hon_ls_callable_class_guard": {
        "app.py": _HD
        + "class RequireRole:\n    def __init__(self, role: str): self.role = role\n"
        + "    def __call__(self, c, h):\n"
        + "        if not c.headers.get('authorization'): raise NotAuthorizedException()\n"
        + "class C(Controller):\n    path = '/'\n    @get('/p', guards=[RequireRole('admin')])\n"
        + "    async def p(self) -> str: return 'OPEN'\n"
        + "app = Litestar([C])\n"
    },
    "hon_ls_router_guard": {
        "app.py": _HD
        + _OK_GUARD
        + "@get('/p')\nasync def p() -> str: return 'OPEN'\n"
        + "r = Router(path='/', route_handlers=[p], guards=[ok])\napp = Litestar([r])\n"
    },
}


@pytest.mark.parametrize("name", sorted(_OPEN_PROBES))
def test_open_litestar_routes_never_protected(tmp_path: Path, name: str) -> None:
    """Every open Litestar probe must not be labeled protected."""
    assert _route_status(tmp_path, _OPEN_PROBES[name]) != "protected"


@pytest.mark.parametrize("name", sorted(_HONEST_PROTECTED))
def test_honest_litestar_routes_stay_protected(tmp_path: Path, name: str) -> None:
    """Every honest Litestar guard/policy route with no unsafe override stays protected."""
    assert _route_status(tmp_path, _HONEST_PROTECTED[name]) == "protected"


@pytest.mark.parametrize("name", sorted(_HONEST_NOT_DETERMINED))
def test_honest_unproven_litestar_routes_not_determined(tmp_path: Path, name: str) -> None:
    """Unproven Litestar shapes stay not_determined rather than guessing."""
    assert _route_status(tmp_path, _HONEST_NOT_DETERMINED[name]) == "not_determined"
