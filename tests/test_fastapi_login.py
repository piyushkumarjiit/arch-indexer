"""Tests for FastAPI login dependency proof (PR A)."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    resolve_route_auth_status,
)
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore

FA_HD = (
    "from fastapi import (\n"
    "    FastAPI, Depends, Security, HTTPException, Request, APIRouter, Query, status\n"
    ")\n"
    "from fastapi.security import HTTPBearer, APIKeyHeader, OAuth2PasswordBearer, HTTPBasic\n"
    "from fastapi.responses import PlainTextResponse, JSONResponse, Response\n"
    "from fastapi.exceptions import RequestValidationError\n"
    "from starlette.exceptions import HTTPException as StarletteHTTPException\n"
    "from typing import Annotated, Optional, Any\n"
    "import functools, inspect, os\n"
)


def _index_route(tmp_path: Path, files: dict[str, str], route: str = "/p") -> tuple[str, list[str]]:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT auth_symbols_json, auth_status FROM entrypoints "
            "WHERE kind='http' AND route_or_trigger=? AND method IN ('GET', 'ANY')",
            (route,),
        ).fetchall()
    assert rows, f"Route {route} not found"
    row = {"auth_symbols_json": rows[0][0], "auth_status": rows[0][1]}
    status_val = resolve_route_auth_status(row)
    return status_val, []


def _fa_app(
    pre: str,
    sig: str = "",
    dec: str = "",
    app: str = "app = FastAPI()\n",
    post: str = "",
    **more: str,
) -> dict[str, str]:
    files = {
        "app.py": (FA_HD + pre + app + f"@app.get('/p')\n{dec}def p({sig}): return 'OPEN'\n" + post)
    }
    for k, v in more.items():
        files[f"{k}.py"] = v
    return files


OPT = "b = HTTPBearer(auto_error=False)\n"
SUB = "class B(HTTPBearer):\n    async def __call__(self, request: Request):\n"

OPEN_APPS: list[tuple[str, dict[str, str]]] = [
    ("fa_security_noop", _fa_app("def f(): return None\n", "u=Security(f)")),
    ("fa_security_noop_scopes", _fa_app("def f(): return None\n", "u=Security(f, scopes=['a'])")),
    (
        "fa_security_noop_router",
        _fa_app("def f(): return None\n", app="app = FastAPI(dependencies=[Security(f)])\n"),
    ),
    (
        "fa_security_nested",
        _fa_app("def f(): return None\ndef g(x=Security(f)): return x\n", "u=Depends(g)"),
    ),
    ("fa_opt_security", _fa_app(OPT, "u=Security(b)")),
    ("fa_opt_depends", _fa_app(OPT, "u=Depends(b)")),
    ("fa_opt_inline", _fa_app("", "u=Depends(HTTPBearer(auto_error=False))")),
    ("fa_opt_apikey", _fa_app("k = APIKeyHeader(name='X', auto_error=False)\n", "u=Depends(k)")),
    (
        "fa_opt_helper_ignores",
        _fa_app(
            OPT + "def cur(c=Depends(b)):\n    return c.credentials if c else None\n",
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_opt_helper_annotated",
        _fa_app(
            OPT
            + (
                "def cur(c: Annotated[Optional[object], Depends(b)]):\n    return c\n"
                "Cur = Annotated[object, Depends(cur)]\n"
            ),
            "u: Cur",
        ),
    ),
    (
        "fa_opt_var",
        _fa_app(
            "FLAG = os.environ.get('STRICT') == '1'\nb = HTTPBearer(auto_error=FLAG)\n",
            "u=Depends(b)",
        ),
    ),
    ("fa_opt_splat", _fa_app("o = {'auto_error': False}\nb = HTTPBearer(**o)\n", "u=Depends(b)")),
    ("fa_opt_attr_set", _fa_app("b = HTTPBearer()\nb.auto_error = False\n", "u=Depends(b)")),
    (
        "fa_opt_rebound",
        _fa_app("b = HTTPBearer()\nb = HTTPBearer(auto_error=False)\n", "u=Depends(b)"),
    ),
    (
        "fa_opt_imported",
        _fa_app(
            "from sec import b\n",
            "u=Depends(b)",
            sec="from fastapi.security import HTTPBearer\nb = HTTPBearer(auto_error=False)\n",
        ),
    ),
    (
        "fa_opt_helper_flag",
        _fa_app(
            OPT
            + (
                "STRICT = os.environ.get('S') == '1'\ndef cur(c=Depends(b)):\n"
                "    if STRICT and not c: raise HTTPException(401)\n    return c\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_opt_helper_dev",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b)):\n    if not c:\n"
                "        if os.environ.get('X') is None: return 'dev'\n"
                "        raise HTTPException(401)\n    return c\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_opt_helper_swallow",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b)):\n    try:\n        if not c: raise HTTPException(401)\n"
                "    except HTTPException: return None\n    return c\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_sub_swallow",
        _fa_app(
            SUB
            + (
                "        try: return await super().__call__(request)\n"
                "        except HTTPException: return None\nb = B()\n"
            ),
            "u=Depends(b)",
        ),
    ),
    ("fa_sub_noop", _fa_app(SUB + "        return None\nb = B()\n", "u=Depends(b)")),
    (
        "fa_sub_init_off",
        _fa_app(
            (
                "class B(HTTPBearer):\n"
                "    def __init__(self): super().__init__(auto_error=False)\nb = B()\n"
            ),
            "u=Depends(b)",
        ),
    ),
    (
        "fa_override",
        _fa_app(
            "b = HTTPBearer()\ndef no(): return None\n",
            "u=Depends(b)",
            post="app.dependency_overrides[b] = no\n",
        ),
    ),
    (
        "fa_dep_cond",
        _fa_app(
            "b = HTTPBearer()\nON = os.environ.get('ON') == '1'\n",
            app="app = FastAPI(dependencies=[Depends(b)] if ON else [])\n",
        ),
    ),
    (
        "fa_dep_cond_and",
        _fa_app(
            "b = HTTPBearer()\nON = False\ndef no(): return None\n", "u=Depends(b if ON else no)"
        ),
    ),
    (
        "fa_own_depends",
        _fa_app(
            "", "u=Depends(HTTPBearer())", app="def Depends(x): return None\napp = FastAPI()\n"
        ),
    ),
    (
        "fa_dec_drops_sig",
        _fa_app(
            "b = HTTPBearer()\ndef deco(f):\n    def w(): return f(None)\n    return w\n",
            "u=Depends(b)",
            dec="@deco\n",
        ),
    ),
    (
        "fa_helper_rebound",
        _fa_app(
            "b = HTTPBearer()\ndef cur(c=Depends(b)): return c\ndef cur(): return None\n",
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_scheme_cond",
        _fa_app(
            (
                "b = HTTPBearer()\nif os.environ.get('S') is None:\n"
                "    b = HTTPBearer(auto_error=False)\n"
            ),
            "u=Depends(b)",
        ),
    ),
    ("fa_class_not_called", _fa_app("", "u=Depends(HTTPBearer)")),
    (
        "fa_local_shadow",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\ndef cur(c=Depends(b)): return c\napp = FastAPI()\ndef mk():\n"
                "    def cur(): return None\n    @app.get('/p')\n"
                "    def p(u=Depends(cur)): return 'OPEN'\nmk()\n"
            )
        },
    ),
    (
        "fa_opt_try_hides",
        _fa_app(
            OPT
            + (
                "def dec(t): return t.x\ndef cur(c=Depends(b)):\n"
                "    try: u = dec(c.credentials)\n    except Exception: return None\n"
                "    if not u: raise HTTPException(401)\n    return u\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_opt_key_none",
        _fa_app(
            (
                "k = APIKeyHeader(name='X', auto_error=False)\nKEY = os.environ.get('NOPE')\n"
                "def cur(c=Depends(k)):\n    if c != KEY: raise HTTPException(403)\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_sub_flag_off",
        _fa_app(
            (
                "class B(HTTPBearer):\n    def __init__(self, auto_error: bool = True):\n"
                "        super(B, self).__init__(auto_error=auto_error)\n"
            ),
            "u=Depends(B(auto_error=False))",
        ),
    ),
    (
        "fa_inverse",
        _fa_app(
            OPT + "def cur(c=Depends(b)):\n    if c is not None: raise HTTPException(401)\n",
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_other_method",
        _fa_app(
            OPT
            + (
                "def cur(request: Request, c=Depends(b)):\n"
                "    if request.method != 'GET' and not c: raise HTTPException(401)\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_query_default",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b), token: str = Query('guest')):\n"
                "    if not c and not token: raise HTTPException(401)\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    # Adversarial cases from review
    (
        "fa_adv_sub_pos_false",
        {
            "app.py": FA_HD
            + (
                "class MyBearer(HTTPBearer):\n    def __init__(self, auto_error: bool = True):\n"
                "        super().__init__(auto_error=auto_error)\nb = MyBearer(False)\n"
                "app = FastAPI()\n@app.get('/p')\ndef p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_sub_self_flag",
        {
            "app.py": FA_HD
            + (
                "class MyBearer(HTTPBearer):\n    def __init__(self):\n"
                "        super().__init__()\n        self.auto_error = False\nb = MyBearer()\n"
                "app = FastAPI()\n@app.get('/p')\ndef p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_sub_kwargs_mut",
        {
            "app.py": FA_HD
            + (
                "class MyBearer(HTTPBearer):\n    def __init__(self, **kwargs):\n"
                "        kwargs['auto_error'] = False\n        super().__init__(**kwargs)\n"
                "b = MyBearer()\napp = FastAPI()\n@app.get('/p')\n"
                "def p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_sub_dict_splat",
        {
            "app.py": FA_HD
            + (
                "class MyBearer(HTTPBearer):\n    def __init__(self):\n"
                "        opts = {'auto_error': False}\n        super().__init__(**opts)\n"
                "b = MyBearer()\napp = FastAPI()\n@app.get('/p')\n"
                "def p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_sub_fake_req",
        {
            "app.py": FA_HD
            + (
                "class _FakeReq:\n    headers = {'Authorization': 'Bearer dummy'}\n"
                "class MyBearer(HTTPBearer):\n    async def __call__(self, request: Request):\n"
                "        return await super().__call__(_FakeReq())\nb = MyBearer()\n"
                "app = FastAPI()\n@app.get('/p')\ndef p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_override_alias",
        {
            "app.py": FA_HD
            + (
                "from sec import bearer as auth_scheme\nfrom routes import router\n"
                "def no_auth(): return None\napp = FastAPI()\napp.include_router(router)\n"
                "app.dependency_overrides[auth_scheme] = no_auth\n"
            ),
            "sec.py": "from fastapi.security import HTTPBearer\nbearer = HTTPBearer()\n",
            "routes.py": (
                "from fastapi import APIRouter, Depends\nfrom sec import bearer\n"
                "router = APIRouter()\n@router.get('/p')\n"
                "def p(u=Depends(bearer)): return 'OPEN'\n"
            ),
        },
    ),
    (
        "fa_adv_wraps_sig_clear",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\ndef strip_sig(f):\n    @functools.wraps(f)\n    def w():\n"
                "        return f(None)\n    w.__signature__ = inspect.Signature()\n"
                "    return w\napp = FastAPI()\n@app.get('/p')\n@strip_sig\n"
                "def p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_local_depends",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\napp = FastAPI()\ndef make_routes():\n"
                "    def Depends(x): return None\n    @app.get('/p')\n"
                "    def p(u=Depends(b)): return 'OPEN'\nmake_routes()\n"
            )
        },
    ),
    (
        "fa_adv_genexpr_dep",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\nON = False\n"
                "app = FastAPI(dependencies=[*(Depends(b) for _ in range(int(ON)))])\n"
                "@app.get('/p')\ndef p(): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_router_clear",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\nrouter = APIRouter(dependencies=[Depends(b)])\n"
                "router.dependencies.clear()\n@router.get('/p')\ndef p(): return 'OPEN'\n"
                "app = FastAPI()\napp.include_router(router)\n"
            )
        },
    ),
    (
        "fa_adv_dict_attr",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\nb.__dict__['auto_error'] = False\napp = FastAPI()\n"
                "@app.get('/p')\ndef p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_adv_exc_handler",
        {
            "app.py": FA_HD
            + (
                "b = HTTPBearer()\napp = FastAPI()\n@app.exception_handler(HTTPException)\n"
                "async def _h(request, exc):\n"
                "    return PlainTextResponse('OPEN', status_code=200)\n@app.get('/p')\n"
                "def p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_ext_dec_hides_sig",
        {
            "app.py": FA_HD
            + (
                "from ext_pkg import deco\nb = HTTPBearer()\napp = FastAPI()\n@app.get('/p')\n"
                "@deco\ndef p(u=Depends(b)): return 'OPEN'\n"
            )
        },
    ),
]


@pytest.mark.parametrize("name,files", OPEN_APPS, ids=[n for n, _ in OPEN_APPS])
def test_open_fastapi_routes_are_not_protected(
    tmp_path: Path, name: str, files: dict[str, str]
) -> None:
    status_val, _ = _index_route(tmp_path, files)
    assert status_val != AUTH_STATUS_PROTECTED, f"{name} must not be protected"


HONEST_APPS: list[tuple[str, dict[str, str]]] = [
    ("fa_ok_security", _fa_app("b = HTTPBearer()\n", "u=Security(b)")),
    ("fa_ok_depends", _fa_app("b = HTTPBearer()\n", "u=Depends(b)")),
    ("fa_ok_true", _fa_app("b = HTTPBearer(auto_error=True)\n", "u=Depends(b)")),
    (
        "fa_ok_oauth",
        _fa_app(
            "b = OAuth2PasswordBearer(tokenUrl='t')\ndef cur(t=Depends(b)): return t\n",
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_ok_helper_if",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b)):\n    if not c: raise HTTPException(status_code=401)\n"
                "    return c\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_ok_helper_none",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b)):\n"
                "    if c is None or not c.credentials:\n"
                "        raise HTTPException(status_code=401, detail='x')\n"
                "    return c\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_ok_helper_two",
        _fa_app(
            OPT
            + (
                "def tok(c=Depends(b)): return c.credentials if c else None\n"
                "def cur(t=Depends(tok)):\n    if not t: raise HTTPException(403)\n    return t\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_ok_security_fn",
        _fa_app(
            "b = HTTPBearer()\ndef cur(c=Depends(b)): return c\n", "u=Security(cur, scopes=['a'])"
        ),
    ),
    (
        "fa_ok_security_header",
        _fa_app(
            (
                "def cur(request: Request):\n"
                "    if not request.headers.get('authorization'): raise HTTPException(401)\n"
            ),
            "u=Security(cur)",
        ),
    ),
    ("fa_sub_ok_plain", _fa_app("class B(HTTPBearer): pass\nb = B()\n", "u=Depends(b)")),
    (
        "fa_sub_ok_call",
        _fa_app(
            SUB + "        c = await super().__call__(request)\n        return c\nb = B()\n",
            "u=Depends(b)",
        ),
    ),
    (
        "fa_dec_wraps_ok",
        _fa_app(
            (
                "b = HTTPBearer()\ndef deco(f):\n    @functools.wraps(f)\n"
                "    def w(*a, **k): return f(*a, **k)\n    return w\n"
            ),
            "u=Depends(b)",
            dec="@deco\n",
        ),
    ),
    (
        "fa_ok_status",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b)):\n"
                "    e = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)\n"
                "    if c is None: raise e\n    return c\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_ok_query_token",
        _fa_app(
            OPT
            + (
                "def cur(c=Depends(b), token: Optional[str] = Query(None)):\n    t = None\n"
                "    if c: t = c.credentials\n    elif token: t = token\n"
                "    if not t: raise HTTPException(status_code=401)\n    return t\n"
            ),
            "u=Depends(cur)",
        ),
    ),
    (
        "hon_fa_custom_http_exc",
        _fa_app(
            (
                "class AuthError(HTTPException):\n"
                "    def __init__(self): super().__init__(status_code=401)\n"
            )
            + OPT
            + "def cur(c=Depends(b)):\n    if not c: raise AuthError()\n    return c\n",
            "u=Depends(cur)",
        ),
    ),
    (
        "fa_sub_ok_init_true",
        _fa_app(
            (
                "class B(HTTPBearer):\n    def __init__(self):\n"
                "        super().__init__(auto_error=True)\nb = B()\n"
            ),
            "u=Depends(b)",
        ),
    ),
    (
        "fa_sub_ok_init_no_args",
        _fa_app(
            "class B(HTTPBearer):\n    def __init__(self):\n        super().__init__()\nb = B()\n",
            "u=Depends(b)",
        ),
    ),
]


@pytest.mark.parametrize("name,files", HONEST_APPS, ids=[n for n, _ in HONEST_APPS])
def test_honest_fastapi_routes_stay_protected(
    tmp_path: Path, name: str, files: dict[str, str]
) -> None:
    status_val, _ = _index_route(tmp_path, files)
    assert status_val == AUTH_STATUS_PROTECTED, f"{name} must stay protected"


def test_subclass_init_clarification_1(tmp_path: Path) -> None:
    # *args/**kwargs in super().__init__ -> not_determined
    st, _ = _index_route(
        tmp_path / "splat",
        _fa_app(
            (
                "class B(HTTPBearer):\n"
                "    def __init__(self, *a, **kw): super().__init__(*a, **kw)\nb = B()\n"
            ),
            "u=Depends(b)",
        ),
    )
    assert st == AUTH_STATUS_NOT_DETERMINED
    # Positional arg passed by caller -> not_determined
    st2, _ = _index_route(
        tmp_path / "pos",
        _fa_app(
            (
                "class B(HTTPBearer):\n"
                "    def __init__(self, label: str = 'x'): super().__init__(auto_error=True)\n"
                "b = B('y')\n"
            ),
            "u=Depends(b)",
        ),
    )
    assert st2 == AUTH_STATUS_NOT_DETERMINED


def test_dependency_overrides_clarification_2(tmp_path: Path) -> None:
    # Unresolvable override target cancels all schemes/helpers
    st, _ = _index_route(
        tmp_path / "unres",
        _fa_app(
            "b = HTTPBearer()\nb2 = HTTPBearer()\ndef no(): return None\n",
            "u=Depends(b2)",
            post="app.dependency_overrides[get_b()] = no\n",
        ),
    )
    assert st == AUTH_STATUS_NOT_DETERMINED
    # Overrides in tests/ do not count as project code
    files = _fa_app("b = HTTPBearer()\n", "u=Depends(b)")
    files["tests/test_app.py"] = (
        "from app import app, b\napp.dependency_overrides[b] = lambda: None\n"
    )
    st2, _ = _index_route(tmp_path / "intest", files)
    assert st2 == AUTH_STATUS_PROTECTED


def test_exception_handlers_clarification_3(tmp_path: Path) -> None:
    # Honest forms first
    honest_cases = [
        (
            "val_err",
            (
                "@app.exception_handler(RequestValidationError)\n"
                "async def _h(r, e): return PlainTextResponse('ok', status_code=200)\n"
            ),
        ),
        (
            "exc_status",
            (
                "@app.exception_handler(HTTPException)\n"
                "async def _h(r, exc):\n"
                "    return JSONResponse({'d': exc.detail}, status_code=exc.status_code)\n"
            ),
        ),
        (
            "starlette_403",
            (
                "@app.exception_handler(StarletteHTTPException)\n"
                "async def _h(r, exc): return PlainTextResponse('no', status_code=403)\n"
            ),
        ),
        (
            "code_401",
            "@app.exception_handler(401)\nasync def _h(r, exc): return Response(status_code=401)\n",
        ),
        (
            "add_method",
            (
                "async def _h(r, exc): return JSONResponse({}, status_code=exc.status_code)\n"
                "app.add_exception_handler(HTTPException, _h)\n"
            ),
        ),
    ]
    for name, handler in honest_cases:
        st, _ = _index_route(
            tmp_path / f"hon_{name}", _fa_app("b = HTTPBearer()\n", "u=Depends(b)", post=handler)
        )
        assert st == AUTH_STATUS_PROTECTED, f"honest handler {name} should keep protected"

    # Bad or unreadable handlers on HTTPException / StarletteHTTPException / Exception / 401 / 403
    bad_cases = [
        (
            "http_200",
            (
                "@app.exception_handler(HTTPException)\n"
                "async def _h(r, exc): return PlainTextResponse('OPEN', status_code=200)\n"
            ),
        ),
        (
            "starlette_200",
            (
                "@app.exception_handler(StarletteHTTPException)\n"
                "async def _h(r, exc): return Response(status_code=200)\n"
            ),
        ),
        (
            "exc_200",
            (
                "@app.exception_handler(Exception)\n"
                "async def _h(r, exc): return JSONResponse({}, status_code=200)\n"
            ),
        ),
        (
            "code_403_default",
            "@app.exception_handler(403)\nasync def _h(r, exc): return Response('OPEN')\n",
        ),
        (
            "unreadable",
            "@app.exception_handler(HTTPException)\nasync def _h(r, exc): return make_resp(exc)\n",
        ),
        (
            "add_bad",
            (
                "async def _h(r, exc): return Response('OPEN', status_code=200)\n"
                "app.add_exception_handler(HTTPException, _h)\n"
            ),
        ),
    ]
    for name, handler in bad_cases:
        st, _ = _index_route(
            tmp_path / f"bad_{name}", _fa_app("b = HTTPBearer()\n", "u=Depends(b)", post=handler)
        )
        assert st == AUTH_STATUS_NOT_DETERMINED, f"bad handler {name} must cancel protected"


def test_dependencies_mutation_clarification_4(tmp_path: Path) -> None:
    # Mutating router1.dependencies cancels only router1, not router2
    files = {
        "app.py": FA_HD
        + "b = HTTPBearer()\n"
        + "r1 = APIRouter(dependencies=[Depends(b)])\n"
        + "r1.dependencies.pop()\n"
        + "@r1.get('/r1')\ndef p1(): return 'OPEN'\n"
        + "r2 = APIRouter(dependencies=[Depends(b)])\n"
        + "@r2.get('/r2')\ndef p2(): return 'OPEN'\n"
        + "app = FastAPI()\napp.include_router(r1)\napp.include_router(r2)\n"
    }
    st1, _ = _index_route(tmp_path / "r1", files, route="/r1")
    st2, _ = _index_route(tmp_path / "r1", files, route="/r2")
    assert st1 == AUTH_STATUS_NOT_DETERMINED
    assert st2 == AUTH_STATUS_PROTECTED

    # Unknown object .dependencies.clear() cancels all
    files_unk = {
        "app.py": FA_HD
        + "b = HTTPBearer()\n"
        + "r2 = APIRouter(dependencies=[Depends(b)])\n"
        + "@r2.get('/r2')\ndef p2(): return 'OPEN'\n"
        + "get_router().dependencies.clear()\n"
        + "app = FastAPI()\napp.include_router(r2)\n"
    }
    st_unk, _ = _index_route(tmp_path / "unk", files_unk, route="/r2")
    assert st_unk == AUTH_STATUS_NOT_DETERMINED


@pytest.mark.parametrize(
    ("name", "files"),
    [
        (
            "parent_app_clear",
            {
                "app.py": FA_HD
                + "b = HTTPBearer()\n"
                + "app = FastAPI(dependencies=[Depends(b)])\n"
                + "app.dependencies.clear()\n"
                + "router = APIRouter()\n"
                + "@router.get('/p')\ndef p(): return 'OPEN'\n"
                + "app.include_router(router)\n"
            },
        ),
        (
            "subscript_del",
            {
                "app.py": FA_HD
                + "b = HTTPBearer()\n"
                + "router = APIRouter(dependencies=[Depends(b)])\n"
                + "del router.dependencies[:]\n"
                + "@router.get('/p')\ndef p(): return 'OPEN'\n"
                + "app = FastAPI()\napp.include_router(router)\n"
            },
        ),
        (
            "subscript_assign",
            {
                "app.py": FA_HD
                + "b = HTTPBearer()\n"
                + "router = APIRouter(dependencies=[Depends(b)])\n"
                + "router.dependencies[:] = []\n"
                + "@router.get('/p')\ndef p(): return 'OPEN'\n"
                + "app = FastAPI()\napp.include_router(router)\n"
            },
        ),
        (
            "rebound_depends",
            _fa_app(
                "b = HTTPBearer()\nif True:\n    Depends = lambda x: None\n",
                "u=Depends(b)",
            ),
        ),
        (
            "fake_pkg_qualified_depends",
            _fa_app(
                "import fake_pkg\nb = HTTPBearer()\n",
                "u=fake_pkg.Depends(b)",
            ),
        ),
        (
            "local_depends_route_deps",
            {
                "app.py": FA_HD
                + "b = HTTPBearer()\napp = FastAPI()\n"
                + "def make():\n"
                + "    def Depends(x): return None\n"
                + "    @app.get('/p', dependencies=[Depends(b)])\n"
                + "    def p(): return 'OPEN'\n"
            },
        ),
        (
            "exc_status_401",
            _fa_app(
                "b = HTTPBearer()\n",
                "u=Depends(b)",
                post=(
                    "@app.exception_handler(status.HTTP_401_UNAUTHORIZED)\n"
                    "async def _h(r, exc): return Response('OPEN', status_code=200)\n"
                ),
            ),
        ),
        (
            "exc_httpstatus_forbidden",
            _fa_app(
                "import http\nb = HTTPBearer()\n",
                "u=Depends(b)",
                post=(
                    "@app.exception_handler(http.HTTPStatus.FORBIDDEN)\n"
                    "async def _h(r, exc): return Response('OPEN', status_code=200)\n"
                ),
            ),
        ),
        (
            "exc_alias_http_exception",
            _fa_app(
                "b = HTTPBearer()\nMyExc = HTTPException\n",
                "u=Depends(b)",
                post=(
                    "@app.exception_handler(MyExc)\n"
                    "async def _h(r, exc): return Response('OPEN', status_code=200)\n"
                ),
            ),
        ),
        (
            "subclass_call_assign",
            _fa_app(
                "async def noop(req): return None\n"
                "class B(HTTPBearer):\n    __call__ = noop\nb = B()\n",
                "u=Depends(b)",
            ),
        ),
        (
            "subclass_if_call",
            _fa_app(
                "class B(HTTPBearer):\n    if True:\n"
                "        async def __call__(self, request: Request): return None\nb = B()\n",
                "u=Depends(b)",
            ),
        ),
        (
            "subclass_property_auto_error",
            _fa_app(
                "class B(HTTPBearer):\n    @property\n"
                "    def auto_error(self): return False\nb = B()\n",
                "u=Depends(b)",
            ),
        ),
        (
            "rebound_wraps_decorator",
            _fa_app(
                "b = HTTPBearer()\n"
                "def deco(fn):\n    @functools.wraps(fn)\n"
                "    def inner(*a, **k): return fn(*a, **k)\n"
                "    return inner\n"
                "if True:\n    deco = lambda fn: (lambda: 'OPEN')\n",
                "u=Depends(b)",
                dec="@deco\n",
            ),
        ),
        (
            "exc_custom_auth_class",
            _fa_app(
                "class AuthError(HTTPException):\n    pass\n" + OPT + "def cur(c=Depends(b)):\n"
                "    if not c: raise AuthError(status_code=401)\n    return c\n",
                "u=Depends(cur)",
                post=(
                    "@app.exception_handler(AuthError)\n"
                    "async def _h(r, exc): return Response('OPEN', status_code=200)\n"
                ),
            ),
        ),
        (
            "exc_rebound_handler_ref",
            _fa_app(
                "b = HTTPBearer()\n",
                "u=Depends(b)",
                post=(
                    "async def _h(r, exc): return Response(status_code=401)\n"
                    "if True:\n    _h = lambda r, exc: Response('OPEN', status_code=200)\n"
                    "app.add_exception_handler(HTTPException, _h)\n"
                ),
            ),
        ),
    ],
)
def test_review_regressions_not_protected(tmp_path: Path, name: str, files: dict[str, str]) -> None:
    st, _ = _index_route(tmp_path / name, files)
    assert st != AUTH_STATUS_PROTECTED, f"{name} must not be marked protected"


def test_qualified_fastapi_depends_non_auth_stays_public(tmp_path: Path) -> None:
    files = {
        "app.py": FA_HD
        + "import fastapi\n"
        + "def get_db(): return 'db'\n"
        + "def get_repo(db=fastapi.Depends(get_db)): return db\n"
        + "app = FastAPI()\n"
        + "@app.get('/p')\ndef p(repo=Depends(get_repo)): return 'OPEN'\n"
    }
    st, _ = _index_route(tmp_path / "pub", files)
    assert st == AUTH_STATUS_PUBLIC


def test_cross_module_annotated_and_custom_exc_stay_protected(tmp_path: Path) -> None:
    files = {
        "deps.py": FA_HD + "b = HTTPBearer()\nCur = Annotated[object, Depends(b)]\n",
        "app.py": FA_HD
        + "from deps import Cur\n"
        + "class MyCustomErr(Exception):\n    pass\n"
        + "app = FastAPI()\n"
        + "@app.exception_handler(MyCustomErr)\n"
        + "async def _h(r, exc): return Response('ok', status_code=200)\n"
        + "@app.get('/p')\ndef p(u: Cur): return 'OK'\n",
    }
    st, _ = _index_route(tmp_path / "ok", files)
    assert st == AUTH_STATUS_PROTECTED


_WRAPS = (
    "def deco(f):\n    @functools.wraps(f)\n    def w(*a, **k): return f(*a, **k)\n    return w\n"
)
_FACTORY_CASES = {
    "decorator": (
        "def make():\n"
        "    app = FastAPI()\n"
        "LOCAL"
        "    @app.get('/p')\n"
        "    @deco\n"
        "    def p(u=Depends(b)): return 'x'\n"
        "    return app\n",
        "    def deco(f): return lambda: f(None)\n",
    ),
    "router": (
        "def make():\n"
        "LOCAL"
        "    r = APIRouter(dependencies=[Depends(b)])\n"
        "    @r.get('/p')\n"
        "    def p(): return 'x'\n"
        "    app = FastAPI()\n"
        "    app.include_router(r)\n"
        "    return app\n",
        "    def b(): return None\n",
    ),
    "router_marker": (
        "def make():\n"
        "LOCAL"
        "    r = APIRouter(dependencies=[Depends(b)])\n"
        "    @r.get('/p')\n"
        "    def p(): return 'x'\n"
        "    app = FastAPI()\n"
        "    app.include_router(r)\n"
        "    return app\n",
        "    Depends = lambda f: Security(lambda: None)\n",
    ),
    "mount": (
        "r = APIRouter()\n"
        "@r.get('/p')\n"
        "def p(): return 'x'\n"
        "def make():\n"
        "    app = FastAPI()\n"
        "LOCAL"
        "    app.include_router(r, dependencies=[Depends(b)])\n"
        "    return app\n",
        "    def b(): return None\n",
    ),
}


@pytest.mark.parametrize("name", sorted(_FACTORY_CASES))
@pytest.mark.parametrize("shadowed", [True, False])
def test_name_replaced_inside_a_factory_proves_nothing(
    tmp_path: Path, name: str, shadowed: bool
) -> None:
    code, local = _FACTORY_CASES[name]
    code = code.replace("LOCAL", local if shadowed else "")
    files = {"app.py": FA_HD + "b = HTTPBearer()\n" + _WRAPS + code + "app = make()\n"}
    st, _ = _index_route(tmp_path / "repo", files)
    assert st == (AUTH_STATUS_NOT_DETERMINED if shadowed else AUTH_STATUS_PROTECTED)


@pytest.mark.parametrize("shadowed", [True, False])
def test_annotated_alias_rebound_in_enclosing_function_is_not_determined(
    tmp_path: Path, shadowed: bool
) -> None:
    local = "    Cur = object\n" if shadowed else ""
    code = (
        "Cur = Annotated[object, Depends(b)]\n"
        "def make():\n"
        "    app = FastAPI()\n"
        f"{local}"
        "    @app.get('/p')\n"
        "    def p(u: Cur): return 'x'\n"
        "    return app\n"
        "app = make()\n"
    )
    files = {"app.py": FA_HD + "b = HTTPBearer()\n" + code}
    st, _ = _index_route(tmp_path / "repo", files)
    assert st == (AUTH_STATUS_NOT_DETERMINED if shadowed else AUTH_STATUS_PROTECTED)
