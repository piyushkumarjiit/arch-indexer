# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for declarative RouteSource engine, Litestar pack, and coverage matrix."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.route_rules import (
    DeclarativeRouteSource,
    evaluate_route_example,
    generate_coverage_matrix,
    load_builtin_route_packs,
    render_coverage_matrix_markdown,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_entrypoints(
    repo: Path, cache_dir: Path, *, force_full: bool = True
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    run_index(repo, offline=True, force_full=force_full, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    store = IndexStore(paths.index_db)
    try:
        return graph, store.get_entrypoint_records()
    finally:
        store.close()


def _normalize_graph(graph: dict[str, Any]) -> dict[str, Any]:
    out = dict(graph)
    out.pop("generated_at", None)
    out.pop("timings", None)
    if isinstance(out.get("metadata"), dict):
        meta = dict(out["metadata"])
        meta.pop("generated_at", None)
        meta.pop("phase_timings", None)
        out["metadata"] = meta
    return out


def test_builtin_route_packs_and_inline_examples() -> None:
    packs = load_builtin_route_packs()
    assert len(packs) >= 1
    seen_ids: set[str] = set()
    checked = 0

    for pack in packs:
        assert pack.id.startswith("builtin:routes.")
        assert pack.id not in seen_ids
        seen_ids.add(pack.id)

        for pos in pack.examples.get("positive", ()):
            checked += 1
            actual, expected = evaluate_route_example(pos, packs)
            assert expected, f"Positive example {pos!r} must expect at least one route"
            assert actual == expected, f"Pack {pack.id} failed positive example {pos!r}: {actual}"

        for neg in pack.examples.get("negative", ()):
            checked += 1
            actual, expected = evaluate_route_example(neg, packs)
            assert expected == []
            assert actual == [], f"Pack {pack.id} matched negative example {neg!r}: {actual}"

    assert checked >= 7


def test_coverage_matrix_deterministic() -> None:
    matrix_a = generate_coverage_matrix()
    matrix_b = generate_coverage_matrix()
    assert matrix_a == matrix_b
    serialized = json.dumps(matrix_a, sort_keys=True)
    assert "builtin:routes.litestar" in serialized

    litestar = next(row for row in matrix_a if row["id"] == "builtin:routes.litestar")
    assert litestar["language"] == "python"
    assert litestar["framework"] == "litestar"
    assert litestar["primitive"] == "controller_decorator"
    assert litestar["supports_controller_inheritance"] is True
    assert litestar["supports_standalone_functions"] is True
    assert {"GET", "POST", "PUT", "PATCH", "DELETE"}.issubset(set(litestar["methods"]))
    assert litestar["positive_examples"] >= 4
    assert litestar["negative_examples"] >= 3

    md = render_coverage_matrix_markdown()
    assert "| Pack ID | Language | Framework |" in md
    assert "`builtin:routes.litestar`" in md


def test_litestar_controller_subclass_inheritance_routes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "demo"\ndependencies = ["litestar>=2.0"]\n',
    )
    _write(repo / "app" / "__init__.py", "")
    _write(
        repo / "app" / "base.py",
        (
            "from litestar import Controller\n\n"
            "class SecureController(Controller):\n"
            "    pass\n\n"
            "class DomainBaseController(SecureController):\n"
            "    pass\n"
        ),
    )
    _write(
        repo / "app" / "controllers.py",
        (
            "from litestar import get, post, route\n"
            "from app.base import DomainBaseController\n\n"
            "class ItemController(DomainBaseController):\n"
            '    path = "/api/items"\n\n'
            '    @get(operation_id="ListItems")\n'
            "    async def list_items(self) -> list[str]:\n"
            "        return []\n\n"
            '    @post("/{item_id:int}/publish")\n'
            "    async def publish_item(self, item_id: int) -> dict:\n"
            '        return {"id": item_id}\n\n'
            '    @route("/bulk", http_method=["PUT", "PATCH"])\n'
            "    async def bulk_update(self) -> None:\n"
            "        return None\n\n"
            "    async def _helper(self) -> None:\n"
            "        return None\n"
        ),
    )
    _write(
        repo / "app" / "standalone.py",
        (
            "from litestar import get\n\n"
            '@get("/health")\n'
            "async def health() -> dict:\n"
            '    return {"ok": True}\n'
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps}
    assert ("GET", "/api/items", "app.controllers.ItemController.list_items") in got
    assert (
        "POST",
        "/api/items/{item_id:int}/publish",
        "app.controllers.ItemController.publish_item",
    ) in got
    assert ("PUT", "/api/items/bulk", "app.controllers.ItemController.bulk_update") in got
    assert ("PATCH", "/api/items/bulk", "app.controllers.ItemController.bulk_update") in got
    assert ("GET", "/health", "app.standalone.health") in got
    assert all(ep["symbol_fqname"] != "app.controllers.ItemController._helper" for ep in eps)
    assert all(ep["rule_id"] == "builtin:routes.litestar" for ep in eps)


def test_litestar_negative_no_false_positives(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "mixed"\ndependencies = ["litestar>=2.0"]\n',
    )
    _write(repo / "app" / "__init__.py", "")
    _write(
        repo / "app" / "non_controller.py",
        (
            "from litestar import get\n\n"
            "class PlainHelper:\n"
            '    @get("/nope")\n'
            "    def not_a_controller(self) -> None:\n"
            "        pass\n"
        ),
    )
    _write(
        repo / "app" / "other_decorator.py",
        (
            "def get(path: str):\n"
            "    return lambda fn: fn\n\n"
            '@get("/custom-non-litestar")\n'
            "def custom_fn() -> None:\n"
            "    pass\n"
        ),
    )
    _write(
        repo / "tests" / "test_routes.py",
        (
            "from litestar import get\n\n"
            '@get("/test-only")\n'
            "def test_endpoint() -> None:\n"
            "    pass\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    http_eps = [ep for ep in all_eps if ep["kind"] == "http"]
    assert http_eps == []


def test_litestar_incremental_edit_equivalence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache_inc = tmp_path / "cache-inc"
    cache_full = tmp_path / "cache-full"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "demo"\ndependencies = ["litestar>=2.0"]\n',
    )
    _write(repo / "app" / "__init__.py", "")
    _write(
        repo / "app" / "ctrl.py",
        (
            "from litestar import Controller, get\n\n"
            "class UsersController(Controller):\n"
            '    path = "/users"\n\n'
            '    @get("/")\n'
            "    async def list_users(self) -> list[str]:\n"
            "        return []\n"
        ),
    )
    _index_entrypoints(repo, cache_inc, force_full=True)

    _write(
        repo / "app" / "ctrl.py",
        (
            "from litestar import Controller, get, post\n\n"
            "class UsersController(Controller):\n"
            '    path = "/v2/users"\n\n'
            '    @get("/")\n'
            "    async def list_users(self) -> list[str]:\n"
            "        return []\n\n"
            '    @post("/")\n'
            "    async def create_user(self) -> dict:\n"
            "        return {}\n"
        ),
    )
    inc_graph, inc_eps = _index_entrypoints(repo, cache_inc, force_full=False)
    full_graph, full_eps = _index_entrypoints(repo, cache_full, force_full=True)

    assert _normalize_graph(inc_graph) == _normalize_graph(full_graph)
    assert {(e["method"], e["route_or_trigger"], e["symbol_fqname"]) for e in inc_eps} == {
        (e["method"], e["route_or_trigger"], e["symbol_fqname"]) for e in full_eps
    }


def test_litestar_ignores_non_python_symbols_in_polyglot_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "polyglot"\ndependencies = ["litestar>=2.0"]\n',
    )
    store = IndexStore(":memory:")
    try:
        with store.conn:
            store.conn.execute(
                "INSERT INTO files (path, language, sha256, line_count, module, tier) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("web/ctrl.ts", "typescript", "deadbeef", 10, "web.ctrl", "tree_sitter"),
            )
            store.conn.execute(
                "INSERT INTO symbols "
                "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("web.ctrl.TsController", "TsController", "class", "web/ctrl.ts", 1, 8, "abc"),
            )
            store.conn.execute(
                "INSERT INTO symbols "
                "(fqname, name, kind, file_path, start_line, end_line, body_sha256, "
                "decorators_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "web.ctrl.TsController.list_users",
                    "list_users",
                    "method",
                    "web/ctrl.ts",
                    3,
                    6,
                    "def",
                    json.dumps(['@Get("/ts-users")']),
                ),
            )
            store.conn.execute(
                "INSERT INTO symbol_relations "
                "(source_fqname, target_fqname, kind, file_path, line, tier) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("web.ctrl.TsController", "Controller", "extends", "web/ctrl.ts", 1, "tree_sitter"),
            )
            store.conn.execute(
                "INSERT INTO unresolved_refs (file_path, line, raw_symbol, language, ref_kind) "
                "VALUES (?, ?, ?, ?, ?)",
                ("web/ctrl.ts", 1, "litestar", "typescript", "import"),
            )
        routes = DeclarativeRouteSource().extract_routes(repo, store.conn, [])
        assert routes == []
    finally:
        store.close()


def test_litestar_inherits_path_through_short_base_name(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "demo"\ndependencies = ["litestar>=2.0"]\n',
    )
    _write(
        repo / "app" / "base.py",
        (
            "from litestar import Controller\n\n"
            "class ApiBaseController(Controller):\n"
            '    path = "/api"\n'
        ),
    )
    _write(
        repo / "app" / "users.py",
        (
            "from litestar import get\n\n"
            "class UsersController(ApiBaseController):\n"
            '    @get("/users")\n'
            "    async def list_users(self) -> list[str]:\n"
            "        return []\n"
        ),
    )
    store = IndexStore(":memory:")
    try:
        with store.conn:
            for fp, mod in (("app/base.py", "app.base"), ("app/users.py", "app.users")):
                store.conn.execute(
                    "INSERT INTO files (path, language, sha256, line_count, module, tier) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (fp, "python", "deadbeef", 10, mod, "tree_sitter"),
                )
            store.conn.execute(
                "INSERT INTO symbols "
                "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    "app.base.ApiBaseController",
                    "ApiBaseController",
                    "class",
                    "app/base.py",
                    3,
                    4,
                    "a",
                ),
            )
            store.conn.execute(
                "INSERT INTO symbols "
                "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    "app.users.UsersController",
                    "UsersController",
                    "class",
                    "app/users.py",
                    3,
                    6,
                    "b",
                ),
            )
            store.conn.execute(
                "INSERT INTO symbols "
                "(fqname, name, kind, file_path, start_line, end_line, body_sha256, "
                "decorators_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "app.users.UsersController.list_users",
                    "list_users",
                    "method",
                    "app/users.py",
                    4,
                    6,
                    "c",
                    json.dumps(['@get("/users")']),
                ),
            )
            store.conn.execute(
                "INSERT INTO symbol_relations "
                "(source_fqname, target_fqname, kind, file_path, line, tier) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "app.base.ApiBaseController",
                    "litestar.Controller",
                    "extends",
                    "app/base.py",
                    3,
                    "tree_sitter",
                ),
            )
            store.conn.execute(
                "INSERT INTO symbol_relations "
                "(source_fqname, target_fqname, kind, file_path, line, tier) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "app.users.UsersController",
                    "ApiBaseController",
                    "extends",
                    "app/users.py",
                    3,
                    "tree_sitter",
                ),
            )
        routes = DeclarativeRouteSource().extract_routes(repo, store.conn, [])
        got = {(r["method"], r["route_or_trigger"], r["symbol_fqname"]) for r in routes}
        assert got == {("GET", "/api/users", "app.users.UsersController.list_users")}
    finally:
        store.close()


def test_loco_fluent_builder_routes_and_excludes_tests_cfg(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "Cargo.toml",
        '[package]\nname = "demo-loco"\nversion = "0.1.0"\n\n[dependencies]\nloco-rs = "0.14"\n',
    )
    _write(
        repo / "src" / "lib.rs",
        "pub mod controllers;\npub mod tests_cfg;\n",
    )
    _write(
        repo / "src" / "controllers" / "mod.rs",
        "pub mod monitoring;\npub mod notes;\n",
    )
    _write(
        repo / "src" / "controllers" / "monitoring.rs",
        (
            "use loco_rs::prelude::*;\n\n"
            'pub fn ping() -> &\'static str { "pong" }\n'
            'pub fn health() -> &\'static str { "ok" }\n\n'
            "pub fn routes() -> Routes {\n"
            "    Routes::new()\n"
            '        .add("/_ping", get(ping))\n'
            '        .add("/_health", get(health))\n'
            "}\n"
        ),
    )
    _write(
        repo / "src" / "controllers" / "notes.rs",
        (
            "use loco_rs::prelude::*;\n\n"
            "pub fn list() {}\n"
            "pub fn add() {}\n"
            "pub fn get_one() {}\n"
            "pub fn remove() {}\n\n"
            "pub fn routes() -> Routes {\n"
            "    Routes::new()\n"
            '        .prefix("api/notes")\n'
            '        .add("/", get(list))\n'
            '        .add("/", post(add))\n'
            '        .add("/{id}", get(get_one).delete(remove))\n'
            "}\n"
        ),
    )
    _write(
        repo / "src" / "tests_cfg" / "app.rs",
        (
            "use loco_rs::prelude::*;\n\n"
            "pub fn test_handler() {}\n\n"
            "pub fn routes() -> Routes {\n"
            '    Routes::new().add("/test_only", get(test_handler))\n'
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    assert all("tests_cfg" not in ep["file_path"] for ep in eps)
    got = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/_ping") in got
    assert ("GET", "/_health") in got
    assert ("GET", "/api/notes") in got
    assert ("POST", "/api/notes") in got
    assert ("GET", "/api/notes/{id}") in got
    assert ("DELETE", "/api/notes/{id}") in got
    assert ("GET", "/test_only") not in got
    loco_eps = [ep for ep in eps if ep.get("rule_id") == "builtin:routes.loco"]
    assert len(loco_eps) == 6
    ping_ep = next(ep for ep in loco_eps if ep["route_or_trigger"] == "/_ping")
    assert ping_ep["symbol_fqname"] is not None
    assert ping_ep["symbol_fqname"].endswith("ping")


def test_hono_fluent_builder_routes_and_mounts(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-hono", "dependencies": {"hono": "^4.0.0"}}\n',
    )
    _write(
        repo / "src" / "index.ts",
        (
            "import { Hono } from 'hono'\n\n"
            "function health(c: any) { return c.text('ok') }\n"
            "function createItem(c: any) { return c.json({}) }\n"
            "function authMiddleware(c: any, next: any) { return next() }\n\n"
            "const books = new Hono()\n"
            "books.get('/', (c) => c.json([]))\n"
            "books.get('/:id', (c) => c.json({}))\n\n"
            "const app = new Hono().basePath('/api')\n"
            "app.get('/health', health)\n"
            "app.post('/items', authMiddleware, createItem)\n"
            "app.on(['PUT', 'DELETE'], '/items/:id', (c) => c.text('updated'))\n"
            "app.route('/books', books)\n"
            "export default app\n"
        ),
    )
    _write(
        repo / "src" / "non_hono.ts",
        (
            "const helper = { get: (_p: string, _fn: () => void) => {} }\n"
            "helper.get('/not-a-route', () => {})\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert got == {
        ("GET", "/api/health"),
        ("POST", "/api/items"),
        ("PUT", "/api/items/:id"),
        ("DELETE", "/api/items/:id"),
        ("GET", "/api/books"),
        ("GET", "/api/books/:id"),
    }
    assert all(ep.get("rule_id") == "builtin:routes.hono" for ep in eps)
    health_ep = next(ep for ep in eps if ep["route_or_trigger"] == "/api/health")
    assert health_ep["symbol_fqname"] is not None
    assert health_ep["symbol_fqname"].endswith("health")


def test_fluent_builder_incremental_edit_equivalence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-hono-inc", "dependencies": {"hono": "^4.0.0"}}\n',
    )
    _write(
        repo / "src" / "app.ts",
        (
            "import { Hono } from 'hono'\n"
            "const app = new Hono()\n"
            "app.get('/ping', (c) => c.text('pong'))\n"
            "export default app\n"
        ),
    )
    _index_entrypoints(repo, cache, force_full=True)
    _write(
        repo / "src" / "app.ts",
        (
            "import { Hono } from 'hono'\n"
            "const app = new Hono().basePath('/v2')\n"
            "app.get('/ping', (c) => c.text('pong'))\n"
            "app.post('/echo', (c) => c.text('echo'))\n"
            "export default app\n"
        ),
    )
    inc_graph, _ = _index_entrypoints(repo, cache, force_full=False)
    full_graph, _ = _index_entrypoints(repo, tmp_path / "cache_full", force_full=True)
    assert _normalize_graph(inc_graph) == _normalize_graph(full_graph)


def test_hono_wrapper_initializers_inline_mounts_and_express_disambiguation(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-mixed", "dependencies": {"hono": "^4.0.0", "express": "^4.19.0"}}\n',
    )
    _write(
        repo / "src" / "factory.ts",
        (
            "import { Hono } from 'hono'\n"
            "function listUsers(c: any) { return c.json([]) }\n"
            "function listBooks(c: any) { return c.json([]) }\n"
            "function getBook(c: any) { return c.json({}) }\n"
            "function health(c: any) { return c.text('ok') }\n"
            "function handleEvent(c: any) { return c.text('ok') }\n\n"
            "export const createApp = () => {\n"
            "  const app = new Hono().basePath('/api')\n"
            "  app.get('/users', listUsers)\n"
            "  app.route('/books', new Hono().get('/', listBooks).get('/:id', getBook))\n"
            "  return app\n"
            "}\n\n"
            "const serve = (opts: any) => opts\n"
            "const server = serve({ fetch: new Hono().get('/health', health).fetch })\n\n"
            "let makeHandler: any\n"
            "makeHandler = () => {\n"
            "  const sub = new Hono()\n"
            "  sub.post('/events', handleEvent)\n"
            "  return sub\n"
            "}\n"
            "export { server, makeHandler }\n"
        ),
    )
    _write(
        repo / "src" / "cron.ts",
        (
            "import { Hono } from 'hono'\n"
            "function listJobs(c: any) { return c.json([]) }\n"
            "// validate cronExpression before scheduling\n"
            "const cronApp = new Hono().basePath('/cron')\n"
            "cronApp.get('/jobs', listJobs)\n"
            "export default cronApp\n"
        ),
    )
    _write(
        repo / "src" / "honor_express.ts",
        (
            "function listHonor(_req: any, res: any) { res.json([]) }\n"
            "export function registerHonorRoutes(router: any) {\n"
            "  // honor cache headers\n"
            "  router.get('/honor-roll', listHonor)\n"
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert ("GET", "/api/users", "builtin:routes.hono") in got
    assert ("GET", "/api/books", "builtin:routes.hono") in got
    assert ("GET", "/api/books/:id", "builtin:routes.hono") in got
    assert ("GET", "/health", "builtin:routes.hono") in got
    assert ("POST", "/events", "builtin:routes.hono") in got
    assert ("GET", "/cron/jobs", "builtin:routes.hono") in got
    assert ("GET", "/jobs", None) not in got
    assert ("GET", "/honor-roll", None) in got


def test_fluent_builder_rebound_var_does_not_leak_state(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-rebound", "dependencies": {"hono": "^4.0.0"}}\n',
    )
    _write(
        repo / "src" / "apps.ts",
        (
            "import { Hono } from 'hono'\n"
            "function a(c: any) { return c.text('a') }\n"
            "function b(c: any) { return c.text('b') }\n"
            "function d(c: any) { return c.text('d') }\n\n"
            "export function createPublicApp() {\n"
            "  const sub = new Hono()\n"
            "  sub.get('/a', a)\n"
            "  const app = new Hono()\n"
            "  app.route('/p', sub)\n"
            "  return app\n"
            "}\n\n"
            "export function createAdminApp() {\n"
            "  const sub = new Hono()\n"
            "  sub.get('/b', b)\n"
            "  const app = new Hono()\n"
            "  app.route('/q', sub)\n"
            "  return app\n"
            "}\n\n"
            "export function createStandaloneSub() {\n"
            "  const sub = new Hono()\n"
            "  sub.get('/d', d)\n"
            "  return sub\n"
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert ("GET", "/p/a", "builtin:routes.hono") in got
    assert ("GET", "/q/b", "builtin:routes.hono") in got
    assert ("GET", "/d", "builtin:routes.hono") in got
    assert ("GET", "/q/a", "builtin:routes.hono") not in got
    assert ("GET", "/p/b", "builtin:routes.hono") not in got


def test_koa_fluent_builder_routes_and_negative_controls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-koa", "dependencies": {"koa": "^2.15.0", "@koa/router": "^12.0.0"}}\n',
    )
    _write(
        repo / "src" / "routes.ts",
        (
            "import Router from '@koa/router'\n"
            "import KoaRouter from 'koa-router'\n\n"
            "function listUsers(ctx: any) { ctx.body = [] }\n"
            "function createUser(ctx: any) { ctx.body = {} }\n"
            "function deleteUser(ctx: any) { ctx.status = 204 }\n"
            "function listItems(ctx: any) { ctx.body = [] }\n"
            "function listOrders(ctx: any) { ctx.body = [] }\n"
            "function healthCheck(ctx: any) { ctx.body = 'ok' }\n"
            "function authMiddleware(_ctx: any, next: any) { return next() }\n\n"
            "const router = new Router().prefix('/api')\n"
            "router.get('/users', listUsers)\n"
            "router.post('/users', createUser)\n"
            "router.del('/users/:id', deleteUser)\n\n"
            "const items = new Router({ prefix: '/v1' })\n"
            "items.get('/items', listItems)\n\n"
            "const orders = Router()\n"
            "orders.prefix('/v2')\n"
            "orders.get('/orders', listOrders)\n\n"
            "const sub = new KoaRouter()\n"
            "sub.all('/health', healthCheck)\n\n"
            "const root = new Router()\n"
            "root.use('/ops', authMiddleware, sub.routes(), sub.allowedMethods())\n"
            "const helper = { get: (_p: string, _fn: any) => {} }\n"
            "helper.get('/not-koa', listUsers)\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert got == {
        ("GET", "/api/users", "builtin:routes.koa"),
        ("POST", "/api/users", "builtin:routes.koa"),
        ("DELETE", "/api/users/:id", "builtin:routes.koa"),
        ("GET", "/v1/items", "builtin:routes.koa"),
        ("GET", "/v2/orders", "builtin:routes.koa"),
        ("ANY", "/ops/health", "builtin:routes.koa"),
    }
    users_get = next(
        ep for ep in eps if ep["route_or_trigger"] == "/api/users" and ep["method"] == "GET"
    )
    assert users_get["symbol_fqname"] is not None
    assert users_get["symbol_fqname"].endswith("listUsers")


def test_koa_and_express_mixed_repo_disambiguation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        (
            '{"name": "demo-mixed-koa", '
            '"dependencies": {"koa": "^2.15.0", "@koa/router": "^12.0.0", "express": "^4.19.0"}}\n'
        ),
    )
    _write(
        repo / "src" / "koa_routes.ts",
        (
            "import Router from '@koa/router'\n"
            "function listKoa(ctx: any) { ctx.body = [] }\n"
            "const router = new Router().prefix('/koa')\n"
            "router.get('/users', listKoa)\n"
            "const r = Router()\n"
            "r.get('/ping', listKoa)\n"
        ),
    )
    _write(
        repo / "src" / "express_routes.ts",
        (
            "import express from 'express'\n"
            "function listExp(_req: any, res: any) { res.json([]) }\n"
            "const r = express.Router()\n"
            "r.get('/exp-users', listExp)\n"
        ),
    )
    _write(
        repo / "src" / "express_named.ts",
        (
            "import { Router } from 'express'\n"
            "function listNamed(_req: any, res: any) { res.json([]) }\n"
            "const r = Router()\n"
            "r.get('/exp-named', listNamed)\n"
        ),
    )
    _write(
        repo / "src" / "non_koa_router.ts",
        (
            "class Router { get(_p: string, _fn: any) {} }\n"
            "const custom = new Router()\n"
            "custom.get('/not-koa-route', () => {})\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert got == {
        ("GET", "/koa/users", "builtin:routes.koa"),
        ("GET", "/ping", "builtin:routes.koa"),
        ("GET", "/exp-users", None),
        ("GET", "/exp-named", None),
    }


def test_fiber_fluent_routes_groups_and_mount(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "go.mod",
        "module example.com/fiberdemo\n\ngo 1.22\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
    )
    _write(
        repo / "main.go",
        (
            "package main\n\n"
            'import "github.com/gofiber/fiber/v2"\n\n'
            "func listUsers(c *fiber.Ctx) error { return nil }\n"
            "func createUser(c *fiber.Ctx) error { return nil }\n"
            "func authMiddleware(c *fiber.Ctx) error { return c.Next() }\n"
            "func adminStats(c *fiber.Ctx) error { return nil }\n"
            "func handleCustom(c *fiber.Ctx) error { return nil }\n\n"
            "func setup() *fiber.App {\n"
            "\tapp := fiber.New()\n"
            '\tapi := app.Group("/api")\n'
            '\tapi.Get("/users", listUsers)\n'
            '\tapi.Post("/users", authMiddleware, createUser)\n'
            '\tapp.Add([]string{"PUT", "DELETE"}, "/items/:id", handleCustom)\n'
            "\tadmin := fiber.New()\n"
            '\tadmin.Get("/stats", adminStats)\n'
            '\tapp.Mount("/admin", admin)\n'
            '\tclient.Get("/not-a-route")\n'
            '\tcache.New().Get("/not-fiber-cache", listUsers)\n'
            '\tresty.New().Get("/not-fiber-resty", listUsers)\n'
            "\treturn app\n"
            "}\n\n"
            "func setupAssigned() *fiber.App {\n"
            "\tvar app *fiber.App\n"
            "\tapp = fiber.New()\n"
            "\tvar v2 fiber.Router\n"
            '\tv2 = app.Group("/v2")\n'
            '\tv2.Get("/health", listUsers)\n'
            "\treturn app\n"
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert ("GET", "/api/users", "builtin:routes.fiber") in got
    assert ("POST", "/api/users", "builtin:routes.fiber") in got
    assert ("PUT", "/items/:id", "builtin:routes.fiber") in got
    assert ("DELETE", "/items/:id", "builtin:routes.fiber") in got
    assert ("GET", "/admin/stats", "builtin:routes.fiber") in got
    assert ("GET", "/v2/health", "builtin:routes.fiber") in got
    assert all(r[1] not in ("/not-a-route", "/not-fiber-cache", "/not-fiber-resty") for r in got)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert by_route[("POST", "/api/users")]["symbol_fqname"] is not None
    assert by_route[("POST", "/api/users")]["symbol_fqname"].endswith("createUser")

    matrix = generate_coverage_matrix()
    fiber_row = next(row for row in matrix if row["id"] == "builtin:routes.fiber")
    assert fiber_row["language"] == "go"
    assert fiber_row["primitive"] == "fluent_builder"


def test_fiber_activates_via_go_mod_without_import_refs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "go.mod",
        "module example.com/fiberdemo\n\ngo 1.22\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
    )
    _write(
        repo / "main.go",
        (
            "package main\n\n"
            "func ping(c *fiber.Ctx) error { return nil }\n\n"
            "func setup() *fiber.App {\n"
            "\tvar app *fiber.App\n"
            "\tapp = fiber.New()\n"
            '\tapp.Get("/ping", ping)\n'
            "\treturn app\n"
            "}\n"
        ),
    )
    store = IndexStore(":memory:")
    try:
        with store.conn:
            store.conn.execute(
                "INSERT INTO files (path, language, sha256, line_count, module, tier) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("main.go", "go", "deadbeef", 10, "main", "tree_sitter"),
            )
        routes = DeclarativeRouteSource().extract_routes(repo, store.conn, [])
        got = {(r["method"], r["route_or_trigger"], r["rule_id"]) for r in routes}
        assert got == {("GET", "/ping", "builtin:routes.fiber")}
    finally:
        store.close()


def test_fiber_nested_group_call_does_not_mutate_parent_prefix(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "go.mod",
        "module example.com/fiberdemo\n\ngo 1.22\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
    )
    _write(
        repo / "main.go",
        (
            "package main\n\n"
            "func health(c *fiber.Ctx) error { return nil }\n"
            "func registerUsers(r fiber.Router) {}\n\n"
            "func setup() *fiber.App {\n"
            "\tapp := fiber.New()\n"
            '\tregisterUsers(app.Group("/users"))\n'
            '\tapp.Get("/health", health)\n'
            "\treturn app\n"
            "}\n"
        ),
    )
    store = IndexStore(":memory:")
    try:
        with store.conn:
            store.conn.execute(
                "INSERT INTO files (path, language, sha256, line_count, module, tier) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("main.go", "go", "deadbeef", 12, "main", "tree_sitter"),
            )
        routes = DeclarativeRouteSource().extract_routes(repo, store.conn, [])
        got = {(r["method"], r["route_or_trigger"], r["rule_id"]) for r in routes}
        assert ("GET", "/health", "builtin:routes.fiber") in got
        assert ("GET", "/users/health", "builtin:routes.fiber") not in got
    finally:
        store.close()


def test_poem_fluent_builder_routes_and_negative_controls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "Cargo.toml",
        '[package]\nname = "demo-poem"\nversion = "0.1.0"\n[dependencies]\npoem = "3"\n',
    )
    _write(
        repo / "src" / "main.rs",
        (
            "use poem::{get, handler, post, Route};\n\n"
            '#[handler]\nfn hello() -> &\'static str { "hi" }\n'
            '#[handler]\nfn list_items() -> &\'static str { "[]" }\n'
            '#[handler]\nfn create_item() -> &\'static str { "ok" }\n'
            '#[handler]\nfn ping() -> &\'static str { "pong" }\n\n'
            "fn main() {\n"
            '    let api = Route::new().at("/ping", get(ping));\n'
            '    let v2 = Route::new().at("/v2/status", get(ping));\n'
            "    let _app = Route::new()\n"
            '        .at("/hello/:name", poem::get(hello))\n'
            '        .at("/items", get(list_items).post(create_item))\n'
            '        .nest("/api", api)\n'
            '        .nest_no_strip("/v2", v2);\n'
            "    let helper = FakeRoute::new();\n"
            '    helper.at("/not-poem", get(hello));\n'
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert got == {
        ("GET", "/hello/:name", "builtin:routes.poem"),
        ("GET", "/items", "builtin:routes.poem"),
        ("POST", "/items", "builtin:routes.poem"),
        ("GET", "/api/ping", "builtin:routes.poem"),
        ("GET", "/v2/status", "builtin:routes.poem"),
    }
    hello_ep = next(ep for ep in eps if ep["route_or_trigger"] == "/hello/:name")
    assert hello_ep["symbol_fqname"] is not None
    assert hello_ep["symbol_fqname"].endswith("hello")


def test_loco_fluent_routes_skip_cfg_test_blocks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "Cargo.toml",
        (
            '[package]\nname = "demo-loco-cfg-test"\nversion = "0.1.0"\n\n'
            '[dependencies]\nloco-rs = "0.14"\n'
        ),
    )
    _write(
        repo / "src" / "lib.rs",
        (
            "use loco_rs::prelude::*;\n\n"
            "pub fn prod_handler() {}\n"
            "pub fn test_handler() {}\n\n"
            "pub fn routes() -> Routes {\n"
            '    Routes::new().add("/prod", get(prod_handler))\n'
            "}\n\n"
            "#[cfg( test )]\n"
            "fn test_fn_routes() -> Routes {\n"
            '    Routes::new().add("/test-fn", get(test_handler))\n'
            "}\n\n"
            "struct TestHelper;\n"
            "#[cfg(test)]\n"
            "impl TestHelper {\n"
            "    fn routes() -> Routes {\n"
            '        Routes::new().add("/test-impl", get(test_handler))\n'
            "    }\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "// comment between cfg(test) and mod tests\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn can_build_routes() {\n"
            '        let _r = Routes::new().add("/test-route", get(test_handler));\n'
            "    }\n"
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert got == {("GET", "/prod", "builtin:routes.loco")}


def test_rust_trait_impl_events_skip_cfg_test_blocks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "Cargo.toml",
        (
            '[package]\nname = "demo-loco-worker-cfg-test"\nversion = "0.1.0"\n\n'
            '[dependencies]\nloco-rs = "0.14"\n'
        ),
    )
    _write(
        repo / "src" / "lib.rs",
        (
            "pub struct ProdWorker;\n"
            "impl BackgroundWorker<String> for ProdWorker {\n"
            "    async fn perform(&self, _args: String) -> Result<(), ()> { Ok(()) }\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "pub struct TestImplWorker;\n"
            "#[cfg(test)]\n"
            "impl BackgroundWorker<String> for TestImplWorker {\n"
            "    async fn perform(&self, _args: String) -> Result<(), ()> { Ok(()) }\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    pub struct TestModWorker;\n"
            "    impl BackgroundWorker<String> for TestModWorker {\n"
            "        async fn perform(&self, _args: String) -> Result<(), ()> { Ok(()) }\n"
            "    }\n"
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    worker_eps = [ep for ep in all_eps if ep.get("rule_id") == "builtin:routes.loco-workers"]
    names = {ep["name"] for ep in worker_eps}
    assert names == {"ProdWorker.perform"}


def test_rust_rocket_skips_cfg_test_mounts_and_handlers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "Cargo.toml",
        (
            '[package]\nname = "demo-rocket-cfg-test"\nversion = "0.1.0"\n\n'
            '[dependencies]\nrocket = "0.5"\n'
        ),
    )
    _write(
        repo / "src" / "main.rs",
        (
            "use rocket::{get, routes};\n\n"
            '#[get("/users")]\n'
            "fn list_users() {}\n\n"
            "fn rocket() -> rocket::Rocket<rocket::Build> {\n"
            '    rocket::build().mount("/api", routes![list_users])\n'
            "}\n\n"
            "#[cfg(test)]\n"
            '#[get("/test-fn")]\n'
            "fn test_fn_handler() {}\n\n"
            "#[cfg(test)]\n"
            "fn test_fn_mount() {\n"
            '    let _r = rocket::build().mount("/dup", routes![list_users]);\n'
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            '    #[get("/test-mod")]\n'
            "    fn test_mod_handler() {}\n"
            "    #[test]\n"
            "    fn test_rocket_client() {\n"
            '        let _r = rocket::build().mount("/", routes![list_users]);\n'
            "    }\n"
            "}\n"
        ),
    )

    _graph, all_eps = _index_entrypoints(repo, cache)
    eps = [ep for ep in all_eps if ep["kind"] == "http"]
    got = {(ep["method"], ep["route_or_trigger"], ep.get("rule_id")) for ep in eps}
    assert got == {("GET", "/api/users", "builtin:routes.rocket")}
