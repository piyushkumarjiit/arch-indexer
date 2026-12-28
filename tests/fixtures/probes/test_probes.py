"""Sanitized probe test suite from the next-plan appendix with recorded baselines."""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index

_PROBES_DIR = str(Path(__file__).resolve().parent)
if _PROBES_DIR not in sys.path:
    sys.path.insert(0, _PROBES_DIR)

import probes_handler  # noqa: E402
import probes_login  # noqa: E402
import probes_next2  # noqa: E402
import probes_path  # noqa: E402
import probes_sinks  # noqa: E402

# Today's recorded baseline results and strict xfail reasons for failing probes.
PATH_XFAILS: dict[str, str] = {
    "go-gin-2-func-same-file": (
        "Go mount prefix not propagated into same-file helper function (got GET /users)"
    ),
    "go-gin-3-func-other-pkg": "Go mount prefix not propagated across packages (got GET /users)",
    "go-gin-4-method-of-handler": (
        "Go mount prefix not propagated into handler method (got GET /users)"
    ),
    "go-gin-5-struct-field": "Go mount prefix not tracked through struct field (got GET /users)",
    "go-gin-6-returned-group": (
        "Go mount prefix not tracked through returned router group (got GET /users)"
    ),
    "go-gin-7-interface-param": "Go gin.IRouter param not admitted as router type (got GET /users)",
    "go-echo-2-func": (
        "Echo group mount prefix not propagated into helper function (got GET /users)"
    ),
    "go-std-2-stripprefix": (
        "net/http StripPrefix mount not propagated to sub-mux (got ANY /api/, GET /users)"
    ),
    "go-mux-1-subrouter": "gorilla/mux PathPrefix().Subrouter() routes not extracted",
    "go-mux-2-func": "gorilla/mux subrouter prefix not propagated into helper (got GET /all)",
    "go-fiber-2-func": "Fiber fiber.Router param not admitted as router type",
    "fastify-2-require": "Fastify require() plugin prefix not propagated (got GET /user)",
    "fastify-3-import": "Fastify imported plugin prefix not propagated (got GET /all)",
    "fastify-4-nested": "Fastify nested register() prefixes not propagated (got GET /all)",
    "fastify-5-local-name": "Fastify local plugin function prefix not propagated (got GET /users)",
    "fastify-6-dynamic-import": (
        "Fastify dynamic import() plugin prefix not propagated (got GET /all)"
    ),
    "hono-2-files": "Hono cross-file app.route() prefix not propagated (got GET /)",
    "hono-3-chained-files": "Hono basePath + chained route() prefixes not propagated",
    "hono-4-named-export": "Hono named export sub-app prefix not propagated (got GET /me)",
    "hono-5-nested-files": "Hono nested app.route() prefixes not propagated (got GET /me)",
    "hono-6-openapi": "Hono OpenAPIHono app.openapi() routes not extracted",
    "hono-7-factory-app": "Hono createFactory().createApp() routes not extracted",
    "hono-8-named-handler": (
        "Hono cross-file route() prefix not propagated with named handler (got GET /all)"
    ),
}

LOGIN_XFAILS: dict[str, str] = {
    "next-1-verifySession-null": (
        "Next.js DAL verifySession returning null not recognized (status=not_determined)"
    ),
    "next-7-supabase-getUser": (
        "Next.js Supabase createClient().auth.getUser() not recognized (status=not_determined)"
    ),
    "next-10-clerk-middleware": (
        "Next.js clerkMiddleware + createRouteMatcher not propagated to route"
    ),
    "hono-6-betterauth-var": (
        "Hono c.set('user') + c.get('user') check reads optional instead of protected"
    ),
    "hono-7-mounted-sub-guard": "Hono mounted sub-app does not inherit /api/* guard or prefix",
    "hono-8-clerk": "Hono @hono/clerk-auth getAuth() check not recognized (status=not_determined)",
    "nest-4-app-guard": "NestJS APP_GUARD provider not propagated to controller routes",
    "nest-5-app-guard-public": "NestJS APP_GUARD + @Public() metadata not resolved on controller",
    "nest-6-useGlobalGuards": "NestJS app.useGlobalGuards() not propagated to controller routes",
    "nest-7-composed-decorator": "NestJS applyDecorators() composed auth decorator reads public",
    "nest-8-base-controller": "NestJS base controller @UseGuards() not inherited by subclass",
    "nest-x-open-throttler": (
        "NestJS non-auth ThrottlerGuard falsely flagged protected by guard pattern"
    ),
    "nest-x-open-named-guard": "NestJS no-op AuthGuard falsely flagged protected by guard name",
    "go-3-gin-oddname": "Go Gin middleware without auth-like name not inspected for 401 abort",
    "go-5-chi-custom": "Go Chi custom middleware body not inspected for 401 response",
    "go-6-chi-with": "Go Chi r.With(mw) inline middleware not tracked",
    "go-7-std-wrap-route": "Go net/http handler wrapper LoggedIn(...) not inspected",
    "go-8-std-wrap-server": "Go net/http server wrapper LoggedIn(mux) not inspected",
    "go-x-open-verifier-only": (
        "Go chi jwtauth.Verifier without Authenticator falsely flagged protected"
    ),
    "go-x-open-session-loader": "Go Gin SessionLoader middleware falsely flagged protected by name",
}

NEXT2_XFAILS: dict[str, str] = {
    "a-throw-try": "Next.js try/catch throw Error('Unauthorized') reads not_determined",
    "s-user": "Next.js Supabase getUser() (!user) reads not_determined",
    "s-error-or": "Next.js Supabase getUser() (error || !user) reads not_determined",
    "s-data-user": "Next.js Supabase getUser() (error || !data?.user) reads not_determined",
    "c-jwt-cookie": "Next.js cookies().get() + jwtVerify() reads not_determined",
    "i-iron": "Next.js getIronSession() check reads not_determined",
    "m-chain-map": "Next.js NextAuth middleware wrapper not propagated to route",
}

SINKS_XFAILS: dict[str, str] = {
    "py-injected": "Python injected httpx.Client field emits ext:http without host",
    "py-config": "Python cross-file os.environ.get() config URL emits ext:http without host",
    "ts-injected": "TypeScript NestJS injected HttpService emits no external sink",
    "ts-constant": "TypeScript template-literal constant URL emits ext:http without host",
    "ts-instance": "TypeScript axios.create({ baseURL }) instance emits ext:http without host",
    "ts-wrapper": "TypeScript cross-file fetch wrapper emits no external sink",
    "java-direct": "Java RestTemplate URL emits ext:http without host",
    "java-injected": "Java injected RestTemplate URL emits ext:http without host",
    "java-builder": "Java WebClient.Builder URL emits ext:http without host",
    "java-constant": "Java RestClient constant URL emits ext:http without host",
    "java-feign": "Java @FeignClient annotation emits no external sink",
    "cs-direct": "C# HttpClient.GetStringAsync emits no external sink",
    "cs-injected": "C# injected HttpClient emits no external sink",
    "cs-implicit-using": "C# implicit-using HttpClient emits no external sink",
    "cs-factory": "C# IHttpClientFactory.CreateClient() emits no external sink",
    "cs-constant": "C# HttpClient constant URL emits no external sink",
    "rs-injected": "Rust injected reqwest::Client emits ext:http without host",
}

# Recorded baseline outcomes for every probe on current main (PASS or FAIL).
BASELINE_RESULTS: dict[str, str] = {
    **{k: ("FAIL" if k in PATH_XFAILS else "PASS") for k in probes_path.P},
    **{k: "PASS" for k in probes_handler.P},
    **{k: ("FAIL" if k in LOGIN_XFAILS else "PASS") for k in probes_login.P},
    **{k: ("FAIL" if k in NEXT2_XFAILS else "PASS") for k in probes_next2.P},
    **{k: ("FAIL" if k in SINKS_XFAILS else "PASS") for k in probes_sinks.P},
}


def _index_probe(
    tmp_path: Path, files: dict[str, str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    try:
        rows = store.conn.execute(
            "SELECT kind, method, route_or_trigger, auth_status, auth_symbols_json FROM entrypoints"
        ).fetchall()
        graph = build_graph(store, repo)
        return [dict(r) for r in rows], graph
    finally:
        store.close()


def _param(name: str, val: Any, xfails: dict[str, str]):
    marks = [pytest.mark.xfail(strict=True, reason=xfails[name])] if name in xfails else []
    return pytest.param(name, val, id=name, marks=marks)


@pytest.mark.parametrize(
    ("name", "probe"),
    [_param(k, v, PATH_XFAILS) for k, v in probes_path.P.items()],
)
def test_path_probes(tmp_path: Path, name: str, probe: tuple[dict[str, str], list[str]]) -> None:
    files, want = probe
    eps, _ = _index_probe(tmp_path, files)
    got = {f"{r['method']} {r['route_or_trigger']}" for r in eps if r["kind"] == "http"}
    for expected in want:
        assert expected in got, f"{name}: missing {expected} in {sorted(got)}"


@pytest.mark.parametrize(
    ("name", "probe"),
    [_param(k, v, {}) for k, v in probes_handler.P.items()],
)
def test_handler_probes(tmp_path: Path, name: str, probe: tuple[dict[str, str], list[str]]) -> None:
    files, want = probe
    eps, _ = _index_probe(tmp_path, files)
    got = {f"{r['method']} {r['route_or_trigger']}" for r in eps if r["kind"] == "http"}
    for expected in want:
        assert expected in got, f"{name}: missing {expected} in {sorted(got)}"


def _assert_login_probe(tmp_path: Path, name: str, probe: tuple[dict[str, str], list[str]]) -> None:
    files, wants = probe
    eps, _ = _index_probe(tmp_path, files)
    http_eps = [r for r in eps if r["kind"] == "http"]
    for want in wants:
        method_path, expected_state = [part.strip() for part in want.split("=")]
        method, path = method_path.split(" ", 1)
        matches = [
            r
            for r in http_eps
            if r["method"] == method
            and (r["route_or_trigger"].rstrip("/") or "/") == (path.rstrip("/") or "/")
        ]
        assert matches, f"{name}: missing {method_path} in {http_eps}"
        row = matches[0]
        syms = json.loads(row["auth_symbols_json"] or "[]")
        is_protected = (row["auth_status"] == "protected") or (
            row["auth_status"] is None and bool(syms)
        )
        if expected_state == "protected":
            assert is_protected, (
                f"{name}: expected protected, got status={row['auth_status']} syms={syms}"
            )
        else:
            assert not is_protected, (
                f"{name}: expected open, got status={row['auth_status']} syms={syms}"
            )


@pytest.mark.parametrize(
    ("name", "probe"),
    [_param(k, v, LOGIN_XFAILS) for k, v in probes_login.P.items()],
)
def test_login_probes(tmp_path: Path, name: str, probe: tuple[dict[str, str], list[str]]) -> None:
    _assert_login_probe(tmp_path, name, probe)


@pytest.mark.parametrize(
    ("name", "probe"),
    [_param(k, v, NEXT2_XFAILS) for k, v in probes_next2.P.items()],
)
def test_next2_probes(tmp_path: Path, name: str, probe: tuple[dict[str, str], list[str]]) -> None:
    _assert_login_probe(tmp_path, name, probe)


@pytest.mark.parametrize(
    ("name", "probe"),
    [_param(k, v, SINKS_XFAILS) for k, v in probes_sinks.P.items()],
)
def test_sink_probes(
    tmp_path: Path, name: str, probe: tuple[dict[str, str], str, str, str | None]
) -> None:
    files, _, _, want_host = probe
    _, graph = _index_probe(tmp_path, files)
    sinks = graph.get("external_sinks", []) + graph.get("unlinked_external_sinks", [])
    got_ids = [s.get("id") for s in sinks]
    if want_host is not None:
        assert want_host in got_ids, f"{name}: missing {want_host} in {got_ids}"


def test_unverified_cookie_probes_expect_open() -> None:
    """The three unverified-cookie probes must expect 'open' (not protected)."""
    assert probes_login.P["next-2-dal-redirect"][1] == ["GET /api/items = open"]
    assert probes_login.P["next-9-middleware-cookie"][1] == ["GET /api/items = open"]
    assert probes_next2.P["c-req-cookies"][1] == ["GET /api/items = open"]
    assert len(BASELINE_RESULTS) == 130
