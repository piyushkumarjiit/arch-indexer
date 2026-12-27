# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-10: declarative auth extraction and Python/TS HTTP route packs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.core.route_rules import evaluate_route_example, load_builtin_route_packs
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_entrypoints(repo: Path, cache_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    store = IndexStore(paths.index_db)
    try:
        eps = store.get_entrypoint_records()
    finally:
        store.close()
    audit = run_ai_audit(graph, repo, cache_dir=cache_dir)
    return eps, audit


def test_declarative_auth_extraction_litestar_hono_koa_fiber(tmp_path: Path) -> None:
    _write(tmp_path / "pyproject.toml", '[project]\nname = "svc"\ndependencies = ["litestar"]\n')
    _write(
        tmp_path / "package.json",
        json.dumps({"dependencies": {"hono": "^4.0.0", "@koa/router": "^12.0.0"}}),
    )
    _write(
        tmp_path / "go.mod",
        "module example.com/svc\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
    )
    _write(
        tmp_path / "app.py",
        """from litestar import Controller, get, post

def auth_guard():
    pass

def login_required(fn):
    return fn

class UserController(Controller):
    path = "/users"

    @get("/public")
    def list_public(self):
        return []

    @post("/guarded", guards=[auth_guard])
    def create_guarded(self):
        return {}

    @post("/opt", opt={"auth": True})
    def create_opt(self):
        return {}

    @login_required
    @post("/decorated")
    def create_decorated(self):
        return {}

    @post("/open")
    def create_open(self):
        return {}
""",
    )
    _write(
        tmp_path / "src" / "hono_app.ts",
        """import { Hono } from "hono";
function authMiddleware() {}
function jwtVerify() {}
function createItem() {}
function listItems() {}
function deleteAdmin() {}

const app = new Hono();
app.get("/hono/open", listItems);
app.post("/hono/items", authMiddleware, createItem);

const admin = new Hono().basePath("/admin").use(jwtVerify);
admin.post("/users", deleteAdmin);
""",
    )
    _write(
        tmp_path / "src" / "koa_app.ts",
        """import Router from "@koa/router";
function verifySession() {}
function createOrder() {}
function listOrders() {}

const router = new Router({ prefix: "/koa" });
router.get("/orders", listOrders);
router.post("/orders", verifySession, createOrder);
""",
    )
    _write(
        tmp_path / "main.go",
        """package main
import "github.com/gofiber/fiber/v2"
func requireAuth() {}
func jwtMiddleware() {}
func createFiberItem() {}
func getFiberItem() {}
func adminAction() {}

func main() {
    app := fiber.New()
    app.Get("/fiber/open", getFiberItem)
    app.Post("/fiber/items", requireAuth, createFiberItem)
    adm := app.Group("/fiber-admin").Use(jwtMiddleware)
    adm.Post("/run", adminAction)
}
""",
    )

    eps, audit = _index_entrypoints(tmp_path, tmp_path / ".cache")
    by_route = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}

    assert json.loads(by_route[("GET", "/users/public")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/users/guarded")]["auth_symbols_json"]) == ["auth_guard"]
    assert json.loads(by_route[("POST", "/users/opt")]["auth_symbols_json"]) == ["opt:auth"]
    assert json.loads(by_route[("POST", "/users/decorated")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/users/open")]["auth_symbols_json"]) == []

    assert json.loads(by_route[("GET", "/hono/open")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/hono/items")]["auth_symbols_json"]) == ["authMiddleware"]
    assert json.loads(by_route[("POST", "/admin/users")]["auth_symbols_json"]) == ["jwtVerify"]

    assert json.loads(by_route[("GET", "/koa/orders")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/koa/orders")]["auth_symbols_json"]) == ["verifySession"]

    assert json.loads(by_route[("GET", "/fiber/open")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/fiber/items")]["auth_symbols_json"]) == ["requireAuth"]
    assert json.loads(by_route[("POST", "/fiber-admin/run")]["auth_symbols_json"]) == [
        "jwtMiddleware"
    ]

    unprotected = {(r["method"], r["route"]) for r in audit["unprotected_mutating_routes"]}
    assert ("POST", "/users/open") in unprotected
    assert ("POST", "/users/guarded") not in unprotected
    assert ("POST", "/hono/items") not in unprotected
    assert ("POST", "/admin/users") not in unprotected
    assert ("POST", "/koa/orders") not in unprotected
    assert ("POST", "/fiber/items") not in unprotected


def test_sanic_quart_aiohttp_route_packs(tmp_path: Path) -> None:
    _write(
        tmp_path / "pyproject.toml",
        '[project]\nname = "pyweb"\ndependencies = ["sanic", "quart", "aiohttp"]\n',
    )
    _write(
        tmp_path / "sanic_app.py",
        """from sanic import Sanic, Blueprint

bp = Blueprint("users", url_prefix="/sanic/users")

@bp.get("/<uid:int>")
async def get_sanic_user(request, uid):
    return {}

app = Sanic("svc")
app.blueprint(bp)

@app.post("/sanic/items")
async def create_sanic_item(request):
    return {}
""",
    )
    _write(
        tmp_path / "quart_app.py",
        """from quart import Quart, Blueprint

bp = Blueprint("api", __name__, url_prefix="/api")

@bp.get("/health")
async def quart_health():
    return {}

bp_keep = Blueprint("keep", __name__, url_prefix="/keep")

@bp_keep.get("/status")
async def quart_status():
    return {}

app = Quart(__name__)
app.register_blueprint(bp, url_prefix="/quart")
app.register_blueprint(bp_keep)
""",
    )
    _write(
        tmp_path / "aiohttp_app.py",
        """from aiohttp import web

routes = web.RouteTableDef()

@routes.get("/aio/users")
async def list_aio_users(request):
    return None

async def create_aio_item(request):
    return None

app = web.Application()
app.add_routes(routes)
app.router.add_post("/aio/items", create_aio_item)
""",
    )
    _write(
        tmp_path / "unrelated.py",
        """class Plain:
    def get(self, p, fn):
        pass

other = Plain()
other.get("/not-a-route", lambda: None)
""",
    )

    eps, _ = _index_entrypoints(tmp_path, tmp_path / ".cache")
    routes = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}
    assert ("GET", "/sanic/users/<uid:int>") in routes
    assert routes[("GET", "/sanic/users/<uid:int>")]["rule_id"] == "builtin:routes.sanic"
    assert ("POST", "/sanic/items") in routes
    assert ("GET", "/quart/health") in routes
    assert ("GET", "/quart/api/health") not in routes
    assert routes[("GET", "/quart/health")]["rule_id"] == "builtin:routes.quart"
    assert ("GET", "/keep/status") in routes
    assert ("GET", "/aio/users") in routes
    assert ("POST", "/aio/items") in routes
    assert routes[("POST", "/aio/items")]["rule_id"] == "builtin:routes.aiohttp"
    assert not any(r[1] == "/not-a-route" for r in routes)


def test_elysia_and_restify_route_packs(tmp_path: Path) -> None:
    _write(
        tmp_path / "package.json",
        json.dumps({"dependencies": {"elysia": "^1.0.0", "restify": "^11.0.0"}}),
    )
    _write(
        tmp_path / "src" / "elysia_app.ts",
        """import { Elysia } from "elysia";
function listUsers() {}
function createItem() {}

const app = new Elysia({ prefix: "/api" })
  .get("/users", listUsers)
  .group("/v1", (g) => g.post("/items", createItem));
""",
    )
    _write(
        tmp_path / "src" / "restify_app.ts",
        """import restify from "restify";
function authGuard() {}
function listDocs() {}
function deleteDoc() {}

const server = restify.createServer();
server.get("/docs", listDocs);
server.del("/docs/:id", authGuard, deleteDoc);
""",
    )
    _write(
        tmp_path / "src" / "plain.ts",
        """const helper = { get: (_p: string, _fn: unknown) => {} };
helper.get("/ignored", () => {});
""",
    )

    eps, _ = _index_entrypoints(tmp_path, tmp_path / ".cache")
    routes = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}
    assert ("GET", "/api/users") in routes
    assert ("POST", "/api/v1/items") in routes
    assert routes[("GET", "/api/users")]["rule_id"] == "builtin:routes.elysia"
    assert ("GET", "/docs") in routes
    assert ("DELETE", "/docs/:id") in routes
    assert routes[("DELETE", "/docs/:id")]["rule_id"] == "builtin:routes.restify"
    assert json.loads(routes[("DELETE", "/docs/:id")]["auth_symbols_json"]) == ["authGuard"]
    assert not any(r[1] == "/ignored" for r in routes)


def test_all_routes_toml_examples_pass() -> None:
    packs = load_builtin_route_packs()
    assert len(packs) >= 21
    for pack in packs:
        for pos in pack.examples.get("positive", ()):
            actual, expected = evaluate_route_example(pos, packs)
            assert expected
            assert actual == expected, f"{pack.id} failed positive {pos!r}: {actual}"
        for neg in pack.examples.get("negative", ()):
            actual, expected = evaluate_route_example(neg, packs)
            assert expected == []
            assert actual == [], f"{pack.id} matched negative {neg!r}: {actual}"


def test_scoped_middleware_does_not_leak_var_auth(tmp_path: Path) -> None:
    _write(
        tmp_path / "package.json",
        json.dumps({"dependencies": {"hono": "^4.0.0", "@koa/router": "^12.0.0"}}),
    )
    _write(
        tmp_path / "go.mod",
        "module example.com/svc\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
    )
    _write(
        tmp_path / "src" / "hono_scoped.ts",
        """import { Hono } from "hono";
function jwtVerify() {}
function createOrder() {}
function deleteAdmin() {}
function createWildcard() {}

const app = new Hono();
app.use("/admin/*", jwtVerify);
app.basePath("/chained").use(jwtVerify).post("/users", deleteAdmin);
app.post("/public/orders", createOrder);

const locked = new Hono();
locked.use("*", jwtVerify);
locked.post("/locked/items", createWildcard);
""",
    )
    _write(
        tmp_path / "src" / "koa_scoped.ts",
        """import Router from "@koa/router";
function verifySession() {}
function koaPublic() {}
function koaAdmin() {}

const adminRouter = new Router();
adminRouter.post("/panel", koaAdmin);

const router = new Router();
router.use("/admin", verifySession);
router.use("/sub", verifySession, adminRouter.routes());
router.post("/koa/public", koaPublic);
""",
    )
    _write(
        tmp_path / "main.go",
        """package main
import "github.com/gofiber/fiber/v2"
func jwtMiddleware() {}
func adminAction() {}
func publicSignup() {}

func main() {
    app := fiber.New()
    app.Use("/admin", jwtMiddleware)
    app.Group("/chained").Use(jwtMiddleware).Post("/run", adminAction)
    app.Post("/fiber/public", publicSignup)
}
""",
    )

    eps, audit = _index_entrypoints(tmp_path, tmp_path / ".cache")
    by_route = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}

    assert json.loads(by_route[("POST", "/chained/users")]["auth_symbols_json"]) == ["jwtVerify"]
    assert json.loads(by_route[("POST", "/public/orders")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/locked/items")]["auth_symbols_json"]) == ["jwtVerify"]
    assert json.loads(by_route[("POST", "/sub/panel")]["auth_symbols_json"]) == ["verifySession"]
    assert json.loads(by_route[("POST", "/koa/public")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/chained/run")]["auth_symbols_json"]) == ["jwtMiddleware"]
    assert json.loads(by_route[("POST", "/fiber/public")]["auth_symbols_json"]) == []

    unprotected = {(r["method"], r["route"]) for r in audit["unprotected_mutating_routes"]}
    assert ("POST", "/public/orders") in unprotected
    assert ("POST", "/koa/public") in unprotected
    assert ("POST", "/fiber/public") in unprotected
    assert ("POST", "/chained/users") not in unprotected
    assert ("POST", "/chained/run") not in unprotected
    assert ("POST", "/locked/items") not in unprotected
    assert ("POST", "/sub/panel") not in unprotected


def test_elysia_hook_arg_preserves_handler_and_avoids_false_auth(tmp_path: Path) -> None:
    _write(tmp_path / "package.json", json.dumps({"dependencies": {"elysia": "^1.0.0"}}))
    _write(
        tmp_path / "src" / "elysia_hooks.ts",
        """import { Elysia } from "elysia";
const SessionSchema = {};
const TokenSchema = {};
function authGuard() {}
function createAdminItem() {}
function createSession() {}
function createToken() {}

const app = new Elysia()
  .post("/admin/items", authGuard, createAdminItem)
  .post("/sessions", createSession, { body: SessionSchema })
  .route("POST", "/records", createToken, { body: TokenSchema });
""",
    )

    eps, audit = _index_entrypoints(tmp_path, tmp_path / ".cache")
    by_route = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}

    sess = by_route[("POST", "/sessions")]
    assert sess["name"] == "createSession"
    assert sess["symbol_fqname"] is not None
    assert json.loads(sess["auth_symbols_json"]) == []

    tok = by_route[("POST", "/records")]
    assert tok["name"] == "createToken"
    assert tok["symbol_fqname"] is not None
    assert json.loads(tok["auth_symbols_json"]) == []

    unprotected = {(r["method"], r["route"]) for r in audit["unprotected_mutating_routes"]}
    assert ("POST", "/sessions") in unprotected
    assert ("POST", "/records") in unprotected
    assert ("POST", "/admin/items") not in unprotected


def test_litestar_opt_auth_exclusion_keys_not_treated_as_auth(tmp_path: Path) -> None:
    _write(tmp_path / "pyproject.toml", '[project]\nname = "svc"\ndependencies = ["litestar"]\n')
    _write(
        tmp_path / "app.py",
        """from litestar import Controller, post

def auth_guard():
    pass

class UserController(Controller):
    path = "/users"

    @post("/guarded", guards=[auth_guard])
    def guarded(self):
        return {}

    @post("/excluded", opt={"exclude_from_auth": True})
    def excluded(self):
        return {}

    @post("/skipped", opt={"skip_auth": True, "no_auth": True, "bypass_auth": True})
    def skipped(self):
        return {}
""",
    )

    eps, audit = _index_entrypoints(tmp_path, tmp_path / ".cache")
    by_route = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}

    assert json.loads(by_route[("POST", "/users/guarded")]["auth_symbols_json"]) == ["auth_guard"]
    assert json.loads(by_route[("POST", "/users/excluded")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/users/skipped")]["auth_symbols_json"]) == []

    unprotected = {(r["method"], r["route"]) for r in audit["unprotected_mutating_routes"]}
    assert ("POST", "/users/excluded") in unprotected
    assert ("POST", "/users/skipped") in unprotected
    assert ("POST", "/users/guarded") not in unprotected


def test_rust_trailing_with_and_layer_middleware(tmp_path: Path) -> None:
    _write(
        tmp_path / "Cargo.toml",
        '[package]\nname = "svc"\nversion = "0.1.0"\n\n'
        '[dependencies]\npoem = "3"\nloco-rs = "0.12"\n',
    )
    _write(
        tmp_path / "src" / "poem_app.rs",
        """use poem::{get, post, Route};
fn health() {}
fn create() {}

fn public_routes() -> Route {
    Route::new().at("/health", get(health))
}

fn protected_routes() {
    let app = Route::new()
        .at("/items", post(create))
        .with(JwtAuth::new());
}
""",
    )
    _write(
        tmp_path / "src" / "loco_app.rs",
        """use loco_rs::controller::Routes;
fn create_note() {}

fn routes() -> Routes {
    Routes::new()
        .prefix("api/notes")
        .add("/", post(create_note))
        .layer(JwtLayer::new())
}
""",
    )

    eps, audit = _index_entrypoints(tmp_path, tmp_path / ".cache")
    by_route = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}

    assert json.loads(by_route[("GET", "/health")]["auth_symbols_json"]) == []
    assert json.loads(by_route[("POST", "/items")]["auth_symbols_json"]) == ["JwtAuth::new"]
    assert json.loads(by_route[("POST", "/api/notes")]["auth_symbols_json"]) == ["JwtLayer::new"]

    unprotected = {(r["method"], r["route"]) for r in audit["unprotected_mutating_routes"]}
    assert ("POST", "/items") not in unprotected
    assert ("POST", "/api/notes") not in unprotected


def test_litestar_login_required_name_alone_never_counts(tmp_path: Path) -> None:
    _write(tmp_path / "pyproject.toml", '[project]\nname = "svc"\ndependencies = ["litestar"]\n')
    _write(
        tmp_path / "app.py",
        """from litestar import Controller, post

def auth_guard():
    pass

def login_required(fn):
    return fn

class UserController(Controller):
    path = "/users"

    @post("/below")
    @login_required
    def create_below(self):
        return {}

    @post("/guarded", guards=[auth_guard])
    def create_guarded(self):
        return {}

@login_required
class GuardedController(Controller):
    path = "/ctrl"

    @post("/action")
    def do_action(self):
        return {}
""",
    )
    _write(
        tmp_path / "imported_app.py",
        """from litestar import post
from flask_login import login_required

@post("/flask-login")
@login_required
def from_flask_login():
    return {}
""",
    )

    eps, _audit = _index_entrypoints(tmp_path, tmp_path / ".cache")
    by_route = {(e["method"], e["route_or_trigger"]): e for e in eps if e["kind"] == "http"}

    for route in [("POST", "/users/below"), ("POST", "/ctrl/action"), ("POST", "/flask-login")]:
        assert resolve_route_auth_status(by_route[route]) != "protected"
        assert json.loads(by_route[route]["auth_symbols_json"]) == []

    assert json.loads(by_route[("POST", "/users/guarded")]["auth_symbols_json"]) == ["auth_guard"]
    assert resolve_route_auth_status(by_route[("POST", "/users/guarded")]) == "protected"
