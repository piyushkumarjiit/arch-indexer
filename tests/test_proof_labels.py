"""Tests for route and login proof labels, guard-line join, and schema migration."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.core.auth_status import (
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    combine_auth_status_pairs,
)
from arch_indexer.core.proof import login_proof, route_proof
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory
from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers
from arch_indexer.mcp.server import McpStdioServer
from arch_indexer.plugins.scip_routes import _propagate_inherited_routes
from arch_indexer.query import query_entrypoints


def _index(repo: Path, cache: Path) -> IndexStore:
    run_index(repo, cache_dir=cache, offline=True, tier2_only=True)
    return IndexStore.from_repo(repo, cache_dir_override=cache)


def test_protected_points_at_guard_not_route(tmp_path: Path) -> None:
    repo = tmp_path / "flask_app"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.route('/secret')\n"
        "@login_required\n"
        "def secret():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    store = _index(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        assert len(eps) == 1
        ep = eps[0]
        assert ep["login_status"] == AUTH_STATUS_PROTECTED
        assert ep["login_proof"] == "rule:python.login app.py:6"
        assert "route_proof" not in ep
    finally:
        store.close()


def test_stacked_decorators_and_full_name_before_suffix(tmp_path: Path) -> None:
    repo = tmp_path / "stacked"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "def my_cache(fn): return fn\n"
        "\n"
        "@app.route('/stacked')\n"
        "@my_cache\n"
        "@login_required\n"
        "def stacked_view():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    store = _index(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        assert len(eps) == 1
        ep = eps[0]
        assert ep["login_status"] == AUTH_STATUS_PROTECTED
        assert ep["login_proof"] == "rule:python.login app.py:8"
    finally:
        store.close()

    # Full name_text match wins over suffix match when @fake.login_required and
    # @login_required are both stacked on the same function.
    from arch_indexer.core.proof import decorator_guard_lines

    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE symbols (fqname TEXT, name TEXT, file_path TEXT, start_line INTEGER)"
    )
    conn.execute(
        "CREATE TABLE facts (kind TEXT, file_path TEXT, line INTEGER, name_text TEXT, "
        "name_fqname TEXT, extra_json TEXT)"
    )
    conn.execute("INSERT INTO symbols VALUES ('app.v', 'v', 'app.py', 12)")
    conn.execute(
        "INSERT INTO facts VALUES ('decorator', 'app.py', 10, 'fake.login_required', "
        "'app.fake.login_required', ?)",
        (json.dumps({"target_line": 12, "target_name": "v"}),),
    )
    conn.execute(
        "INSERT INTO facts VALUES ('decorator', 'app.py', 11, 'login_required', "
        "'flask_login.login_required', ?)",
        (json.dumps({"target_line": 12, "target_name": "v"}),),
    )
    hits = decorator_guard_lines(
        conn,
        [
            {
                "id": 1,
                "symbol_fqname": "app.v",
                "auth_symbols_json": '["login_required"]',
            }
        ],
    )
    conn.close()
    assert hits == {1: "app.py:11"}


def test_nested_function_with_own_login_required(tmp_path: Path) -> None:
    repo = tmp_path / "nested"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.route('/outer')\n"
        "def outer_view():\n"
        "    @login_required\n"
        "    def inner():\n"
        "        return 'inner'\n"
        "    return inner()\n",
        encoding="utf-8",
    )
    store = _index(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        assert len(eps) == 1
        # Even if an outer dispatcher/rule marked outer_view protected, inner's
        # @login_required at line 7 must never be attributed to outer_view.
        with IndexStore(store.db_path) as rw:
            rw.conn.execute(
                "UPDATE entrypoints SET auth_status = ?, auth_symbols_json = ? "
                "WHERE route_or_trigger = '/outer'",
                (AUTH_STATUS_PROTECTED, '["login_required"]'),
            )
            rw.conn.commit()
        eps2, _ = query_entrypoints(store.conn, kind="http")
        assert eps2[0]["login_proof"] == "rule:python.login line_not_recorded"
    finally:
        store.close()


def test_two_classes_with_same_method_name(tmp_path: Path) -> None:
    repo = tmp_path / "cbv"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "views.py").write_text(
        "from flask_login import login_required\n"
        "\n"
        "class AdminView:\n"
        "    @login_required\n"
        "    def get(self, request):\n"
        "        return None\n"
        "\n"
        "class PublicView:\n"
        "    def get(self, request):\n"
        "        return None\n",
        encoding="utf-8",
    )
    store = _index(repo, tmp_path / "cache")
    try:
        with IndexStore(store.db_path) as rw:
            rw.conn.execute(
                "INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line, "
                "symbol_fqname, auth_symbols_json, auth_status) VALUES "
                "('http', 'get', 'GET', '/admin/', 'views.py', 5, 'views.AdminView.get', "
                "'[\"login_required\"]', 'protected'),"
                "('http', 'get', 'GET', '/public/', 'views.py', 9, 'views.PublicView.get', "
                "'[]', 'public')"
            )
            rw.conn.commit()
        eps, _ = query_entrypoints(store.conn, kind="http")
        by_route = {ep["route_or_trigger"]: ep for ep in eps}
        assert by_route["/admin/"]["login_status"] == AUTH_STATUS_PROTECTED
        assert by_route["/admin/"]["login_proof"] == "rule:python.login views.py:4"
        assert by_route["/public/"]["login_status"] == AUTH_STATUS_PUBLIC
        assert by_route["/public/"]["login_proof"] == "rule:python.login no_guard_found"
    finally:
        store.close()


def test_dispatcher_and_null_status_and_public_labels() -> None:
    assert (
        login_proof(
            {
                "auth_status": AUTH_STATUS_PROTECTED,
                "auth_symbols_json": '["login_required"]',
            },
            "python",
            guard_at="",
        )
        == "rule:python.login line_not_recorded"
    )
    assert (
        login_proof(
            {"auth_status": None, "auth_status_reason": None},
            "python",
        )
        == "unknown:reason_not_recorded"
    )
    assert (
        login_proof(
            {"auth_status": AUTH_STATUS_PUBLIC, "auth_status_reason": None},
            "python",
        )
        == "rule:python.login no_guard_found"
    )


def test_nestjs_public_says_no_guard_decorator_found(tmp_path: Path) -> None:
    repo = tmp_path / "nest"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "nest-app", "dependencies": {"@nestjs/core": "^10.0.0"}}),
        encoding="utf-8",
    )
    (repo / "src" / "app.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller('items')\n"
        "export class AppController {\n"
        "  @Get()\n"
        "  list() { return []; }\n"
        "}\n",
        encoding="utf-8",
    )
    store = _index(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        assert len(eps) == 1
        ep = eps[0]
        assert ep["login_status"] == AUTH_STATUS_PUBLIC
        assert ep["login_proof"] == "rule:typescript.login no_guard_decorator_found"
        raw = store.conn.execute(
            "SELECT auth_status, auth_status_reason FROM entrypoints WHERE kind = 'http'"
        ).fetchone()
        assert raw["auth_status"] == AUTH_STATUS_PUBLIC
        assert raw["auth_status_reason"] == AUTH_REASON_NO_GUARD_DECORATOR
    finally:
        store.close()


def test_inherited_public_nestjs_route_preserves_no_guard_decorator_found() -> None:
    assert combine_auth_status_pairs(
        [(AUTH_STATUS_PUBLIC, AUTH_REASON_NO_GUARD_DECORATOR), (AUTH_STATUS_PUBLIC, None)]
    ) == (AUTH_STATUS_PUBLIC, AUTH_REASON_NO_GUARD_DECORATOR)
    assert combine_auth_status_pairs(
        [(AUTH_STATUS_PUBLIC, AUTH_REASON_NO_GUARD_DECORATOR), (AUTH_STATUS_PROTECTED, None)]
    ) == (AUTH_STATUS_PROTECTED, None)
    assert combine_auth_status_pairs(
        [
            (AUTH_STATUS_PUBLIC, AUTH_REASON_NO_GUARD_DECORATOR),
            (AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD),
        ]
    ) == (AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD)

    entrypoints = [
        {
            "kind": "http",
            "name": "BaseCtrl.list",
            "method": "GET",
            "route_or_trigger": "/items",
            "file_path": "base.ts",
            "line": 10,
            "symbol_fqname": "base.BaseCtrl.list",
            "auth_symbols_json": "[]",
            "auth_status": AUTH_STATUS_PUBLIC,
            "auth_status_reason": AUTH_REASON_NO_GUARD_DECORATOR,
        },
        {
            "kind": "http",
            "name": "OverrideChild.list",
            "method": "GET",
            "route_or_trigger": "/items",
            "file_path": "override_child.ts",
            "line": 5,
            "symbol_fqname": "override_child.OverrideChild.list",
            "auth_symbols_json": "[]",
            "auth_status": AUTH_STATUS_PUBLIC,
            "auth_status_reason": None,
        },
    ]
    symbols = [
        {
            "fqname": "base.BaseCtrl.list",
            "name": "list",
            "kind": "method",
            "file_path": "base.ts",
            "start_line": 10,
            "end_line": 12,
            "start_col": 2,
        },
        {
            "fqname": "override_child.OverrideChild.list",
            "name": "list",
            "kind": "method",
            "file_path": "override_child.ts",
            "start_line": 5,
            "end_line": 7,
            "start_col": 2,
        },
        {
            "fqname": "new_child.NewChild.list",
            "name": "list",
            "kind": "method",
            "file_path": "new_child.ts",
            "start_line": 5,
            "end_line": 7,
            "start_col": 2,
        },
    ]
    relations = [
        {
            "source_fqname": "override_child.OverrideChild",
            "target_fqname": "base.BaseCtrl",
            "kind": "extends",
            "file_path": "override_child.ts",
            "line": 1,
        },
        {
            "source_fqname": "new_child.NewChild",
            "target_fqname": "base.BaseCtrl",
            "kind": "extends",
            "file_path": "new_child.ts",
            "line": 1,
        },
    ]
    result = _propagate_inherited_routes(entrypoints, symbols, relations)
    by_file = {r["file_path"]: r for r in result}
    for fp in ("base.ts", "override_child.ts", "new_child.ts"):
        assert by_file[fp]["auth_status"] == AUTH_STATUS_PUBLIC
        assert by_file[fp]["auth_status_reason"] == AUTH_REASON_NO_GUARD_DECORATOR
        assert (
            login_proof(by_file[fp], "typescript")
            == "rule:typescript.login no_guard_decorator_found"
        )


def test_go_gin_echo_chi_without_middleware_say_unresolved_guard(tmp_path: Path) -> None:
    for fw_name, go_req, imp, setup in (
        (
            "gin",
            "require github.com/gin-gonic/gin v1.9.1\n",
            '"github.com/gin-gonic/gin"',
            'r := gin.Default()\n    r.GET("/open", openHandler)',
        ),
        (
            "echo",
            "require github.com/labstack/echo/v4 v4.11.0\n",
            '"github.com/labstack/echo/v4"',
            'e := echo.New()\n    e.GET("/open", openHandler)',
        ),
        (
            "chi",
            "require github.com/go-chi/chi/v5 v5.0.10\n",
            '"github.com/go-chi/chi/v5"',
            'r := chi.NewRouter()\n    r.Get("/open", openHandler)',
        ),
    ):
        repo = tmp_path / f"go_{fw_name}"
        repo.mkdir()
        (repo / "go.mod").write_text(
            f"module example.com/{fw_name}app\ngo 1.21\n{go_req}",
            encoding="utf-8",
        )
        (repo / "main.go").write_text(
            f"package main\nimport {imp}\n"
            "func openHandler() {}\n"
            f"func main() {{\n    {setup}\n}}\n",
            encoding="utf-8",
        )
        store = _index(repo, tmp_path / f"cache_{fw_name}")
        try:
            eps, _ = query_entrypoints(store.conn, kind="http")
            assert len(eps) == 1, fw_name
            assert eps[0]["login_status"] == AUTH_STATUS_NOT_DETERMINED, fw_name
            assert eps[0]["login_proof"] == f"unknown:{AUTH_REASON_UNRESOLVED_GUARD}", fw_name
            raw = store.conn.execute(
                "SELECT auth_status_reason FROM entrypoints WHERE kind = 'http'"
            ).fetchone()
            assert raw["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, fw_name
        finally:
            store.close()


def test_route_proof_omits_generic_and_formats_builtin_and_repo() -> None:
    base = {"file_path": "app.py", "line": 10}
    assert route_proof({**base, "rule_id": None}, "python") is None
    assert route_proof({**base, "rule_id": "python.route"}, "python") is None
    assert (
        route_proof({**base, "rule_id": "builtin:routes.litestar"}, "python")
        == "rule:routes.litestar"
    )
    assert route_proof({**base, "rule_id": "repo:payments-sdk"}, "python") == "human:payments-sdk"


def test_auth_evidence_preference_and_old_index_migration(tmp_path: Path) -> None:
    assert (
        login_proof(
            {
                "auth_status": AUTH_STATUS_PROTECTED,
                "auth_evidence": '["src/auth.ts:42"]',
            },
            "typescript",
            guard_at="src/other.ts:9",
        )
        == "rule:typescript.login src/auth.ts:42"
    )

    # Create a legacy DB without auth_evidence column.
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO meta(key, value) VALUES ('schema_version', '2');
        CREATE TABLE files (path TEXT PRIMARY KEY, language TEXT, module TEXT, tier TEXT,
            sha256 TEXT, size_bytes INTEGER, lines INTEGER, unit_id TEXT);
        CREATE TABLE symbols (fqname TEXT PRIMARY KEY, name TEXT, kind TEXT, file_path TEXT,
            start_line INTEGER, end_line INTEGER, body_sha256 TEXT, visibility TEXT,
            decorators_json TEXT, unit_id TEXT);
        CREATE TABLE references_tbl (id INTEGER PRIMARY KEY);
        CREATE TABLE unresolved_refs (id INTEGER PRIMARY KEY, file_path TEXT, line INTEGER,
            raw_symbol TEXT, language TEXT, ref_kind TEXT);
        CREATE TABLE entrypoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            method TEXT,
            route_or_trigger TEXT NOT NULL,
            file_path TEXT NOT NULL,
            line INTEGER NOT NULL,
            symbol_fqname TEXT,
            auth_symbols_json TEXT,
            col INTEGER,
            block_end_line INTEGER,
            confidence TEXT,
            rule_id TEXT,
            auth_status TEXT,
            auth_status_reason TEXT
        );
        INSERT INTO files(path, language) VALUES ('app.py', 'python');
        INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line,
            auth_status, auth_status_reason)
        VALUES ('http', 'index', 'GET', '/', 'app.py', 3, 'public', NULL);
        """
    )
    conn.commit()
    conn.close()

    # Opening read-only succeeds without auth_evidence column.
    ro = IndexStore(legacy_db, read_only=True)
    try:
        recs = ro.get_entrypoint_records()
        assert len(recs) == 1
        assert recs[0]["auth_evidence"] is None
        eps, _ = query_entrypoints(ro.conn, kind="http")
        assert eps[0]["login_proof"] == "rule:python.login no_guard_found"
    finally:
        ro.close()

    # Opening read-write migrates the column.
    rw = IndexStore(legacy_db)
    try:
        cols = {r[1] for r in rw.conn.execute("PRAGMA table_info('entrypoints')").fetchall()}
        assert "auth_evidence" in cols
    finally:
        rw.close()


def test_cli_mcp_inventory_parity_and_compact_json(tmp_path: Path) -> None:
    repo = tmp_path / "parity"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\nflask-login\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.route('/priv')\n"
        "@login_required\n"
        "def priv():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    run_index(repo, cache_dir=tmp_path / "cache", offline=True, tier2_only=True)
    store = IndexStore.from_repo(repo, cache_dir_override=tmp_path / "cache")
    try:
        cli_eps, _ = query_entrypoints(store.conn, kind="http")
        inv = build_inventory(store.conn)
    finally:
        store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=tmp_path / "cache")
    try:
        mcp_eps = handlers.dispatch("entrypoints", {"kind": "http"})["entrypoints"]
        assert cli_eps[0]["login_proof"] == mcp_eps[0]["login_proof"]
        assert inv["items"][0]["login_proof"] == mcp_eps[0]["login_proof"]
        assert "route_proof" not in mcp_eps[0]
        assert "route_proof" not in inv["items"][0]

        server = McpStdioServer(handlers)
        resp = server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "entrypoints", "arguments": {"kind": "http"}},
                }
            )
        )
        assert resp is not None
        raw_text = resp["result"]["content"][0]["text"]
        assert '": "' not in raw_text
        assert '", "' not in raw_text
    finally:
        handlers.close()


def test_command_and_job_rows_have_no_login_proof(tmp_path: Path) -> None:
    repo = tmp_path / "jobs"
    repo.mkdir()
    (repo / "tasks.py").write_text("def run():\n    return None\n", encoding="utf-8")
    store = _index(repo, tmp_path / "cache")
    try:
        with IndexStore(store.db_path) as rw:
            rw.conn.execute(
                "INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line, "
                "symbol_fqname, auth_symbols_json, auth_status) VALUES "
                "('command', 'run', '', 'run', 'tasks.py', 1, 'tasks.run', '[]', NULL),"
                "('job', 'run', '', 'nightly', 'tasks.py', 1, 'tasks.run', '[]', NULL),"
                "('http', 'run', 'GET', '/run', 'tasks.py', 1, 'tasks.run', '[]', 'public')"
            )
            rw.conn.commit()
        eps, _ = query_entrypoints(store.conn)
        inv = build_inventory(store.conn)
    finally:
        store.close()
    by_kind = {ep["kind"]: ep for ep in eps}
    assert "login_proof" not in by_kind["command"]
    assert "login_proof" not in by_kind["job"]
    assert by_kind["http"]["login_proof"] == "rule:python.login no_guard_found"
    inv_by_kind = {item["kind"]: item for item in inv["items"]}
    assert "login_proof" not in inv_by_kind["command"]
    assert "login_proof" not in inv_by_kind["job"]
    assert inv_by_kind["http"]["login_proof"] == "rule:python.login no_guard_found"


def test_public_only_because_marked_anonymous_says_marked_anonymous() -> None:
    assert (
        login_proof(
            {
                "auth_status": AUTH_STATUS_NOT_DETERMINED,
                "auth_status_reason": AUTH_REASON_UNRESOLVED_GUARD,
                "login_status": AUTH_STATUS_PUBLIC,
            },
            "python",
        )
        == "rule:python.login marked_anonymous"
    )
    assert (
        login_proof(
            {"auth_status": None, "login_status": AUTH_STATUS_PUBLIC},
            "python",
        )
        == "rule:python.login marked_anonymous"
    )
    assert (
        login_proof(
            {"auth_status": AUTH_STATUS_PUBLIC, "login_status": AUTH_STATUS_PUBLIC},
            "python",
        )
        == "rule:python.login no_guard_found"
    )


def test_decorator_guard_lines_with_40000_symbol_names() -> None:
    from arch_indexer.core.proof import decorator_guard_lines

    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE symbols (fqname TEXT, name TEXT, file_path TEXT, start_line INTEGER)"
    )
    conn.execute(
        "CREATE TABLE facts (kind TEXT, file_path TEXT, line INTEGER, name_text TEXT, "
        "name_fqname TEXT, extra_json TEXT)"
    )
    count = 40000
    conn.executemany(
        "INSERT INTO symbols VALUES (?, ?, ?, 2)",
        [(f"m{i}.v{i}", f"v{i}", f"m{i}.py") for i in range(count)],
    )
    conn.executemany(
        "INSERT INTO facts VALUES ('decorator', ?, 1, 'login_required', "
        "'flask_login.login_required', ?)",
        [
            (f"m{i}.py", json.dumps({"target_line": 2, "target_name": f"v{i}"}))
            for i in range(count)
        ],
    )
    rows = [
        {"id": i, "symbol_fqname": f"m{i}.v{i}", "auth_symbols_json": '["login_required"]'}
        for i in range(count)
    ]
    hits = decorator_guard_lines(conn, rows)
    conn.close()
    assert len(hits) == count
    assert hits[0] == "m0.py:1"
    assert hits[count - 1] == f"m{count - 1}.py:1"


def test_guard_file_edit_updates_line_on_incremental_run(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pages" / "api").mkdir(parents=True)
    (repo / "lib").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "app", "dependencies": {"next": "14.0.0"}}\n')
    guard_file = repo / "lib" / "auth.ts"
    guard_file.write_text(
        "export function requireAuth(req: any, res: any) {\n"
        "  if (!req.headers.authorization) {\n"
        "    return res.status(401).json({ error: 'unauthorized' });\n"
        "  }\n"
        "  return null;\n"
        "}\n"
    )
    (repo / "pages" / "api" / "secret.ts").write_text(
        "import { requireAuth } from '../../lib/auth';\n"
        "export default async function handler(req: any, res: any) {\n"
        "  const denied = requireAuth(req, res);\n"
        "  if (denied) return denied;\n"
        "  return res.status(200).json({ ok: true });\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, tier2_only=True)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path, read_only=True) as store:
        eps1 = [
            ep for ep in store.get_entrypoint_records() if ep["route_or_trigger"] == "/api/secret"
        ]
        assert len(eps1) == 1
        assert json.loads(eps1[0]["auth_evidence"]) == ["lib/auth.ts:3"]
        assert login_proof(eps1[0], lang="typescript") == "rule:typescript.login lib/auth.ts:3"

    # Shift the refusal line in lib/auth.ts without changing its API signature.
    guard_file.write_text("\n\n" + guard_file.read_text())
    run_index(repo, cache_dir=cache_dir, tier2_only=True)
    with IndexStore(db_path, read_only=True) as store:
        eps2 = [
            ep for ep in store.get_entrypoint_records() if ep["route_or_trigger"] == "/api/secret"
        ]
        assert len(eps2) == 1
        assert json.loads(eps2[0]["auth_evidence"]) == ["lib/auth.ts:5"]
        assert login_proof(eps2[0], lang="typescript") == "rule:typescript.login lib/auth.ts:5"


def test_cross_unit_guard_line_shift_updates_auth_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "packages" / "auth" / "src").mkdir(parents=True)
    (repo / "apps" / "api" / "pages" / "api").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "mono", "private": true}\n')
    (repo / "packages" / "auth" / "package.json").write_text('{"name": "@mono/auth"}\n')
    (repo / "packages" / "auth" / "tsconfig.json").write_text("{}\n")
    (repo / "apps" / "api" / "package.json").write_text(
        '{"name": "@mono/api", "dependencies": {"next": "14.0.0", "@mono/auth": "*"}}\n'
    )
    (repo / "apps" / "api" / "tsconfig.json").write_text("{}\n")
    guard_file = repo / "packages" / "auth" / "src" / "guard.ts"
    guard_file.write_text(
        "export function requireUser(req: any, res: any) {\n"
        "  if (!req.headers.authorization) {\n"
        "    return res.status(401).json({ error: 'unauthorized' });\n"
        "  }\n"
        "  return null;\n"
        "}\n"
    )
    (repo / "apps" / "api" / "pages" / "api" / "orders.ts").write_text(
        "import { requireUser } from '../../../../packages/auth/src/guard';\n"
        "export default async function handler(req: any, res: any) {\n"
        "  const denied = requireUser(req, res);\n"
        "  if (denied) return denied;\n"
        "  return res.status(200).json({ orders: [] });\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, tier2_only=True)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path, read_only=True) as store:
        eps1 = [
            ep for ep in store.get_entrypoint_records() if ep["route_or_trigger"] == "/api/orders"
        ]
        assert len(eps1) == 1
        assert json.loads(eps1[0]["auth_evidence"]) == ["packages/auth/src/guard.ts:3"]

    # Shift the refusal line in packages/auth (unit A) without changing its API signature.
    guard_file.write_text("\n\n\n" + guard_file.read_text())
    run_index(repo, cache_dir=cache_dir, tier2_only=True)
    with IndexStore(db_path, read_only=True) as store:
        eps2 = [
            ep for ep in store.get_entrypoint_records() if ep["route_or_trigger"] == "/api/orders"
        ]
        assert len(eps2) == 1
        assert json.loads(eps2[0]["auth_evidence"]) == ["packages/auth/src/guard.ts:6"]


def test_query_impacted_files_handles_pre_auth_evidence_db(tmp_path: Path) -> None:
    from arch_indexer.indexer import _query_impacted_files

    db_path = tmp_path / "index.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE entrypoints ("
        "kind TEXT, name TEXT, method TEXT, route_or_trigger TEXT, "
        "file_path TEXT, line INTEGER, symbol_fqname TEXT, auth_symbols_json TEXT)"
    )
    conn.execute(
        "INSERT INTO entrypoints VALUES "
        "('http', 'handler', 'GET', '/api/a', 'a.ts', 1, 'a.handler', '[]')"
    )
    conn.commit()
    conn.close()

    impacted = _query_impacted_files(
        db_path,
        set(),
        set(),
        http_route_config_changed=False,
        reindexed_paths={"lib/auth.ts"},
    )
    assert impacted == set()


def test_hono_route_persists_auth_evidence_and_proof_through_index(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "hono-app", "dependencies": {"hono": "4.0.0"}}\n')
    (repo / "src" / "mw.ts").write_text(
        "export async function authMw(c: any, next: any) {\n"
        "  if (!c.get('user')) {\n"
        "    return c.json({ error: 'unauthorized' }, 401);\n"
        "  }\n"
        "  await next();\n"
        "}\n"
    )
    (repo / "src" / "app.ts").write_text(
        "import { Hono } from 'hono';\n"
        "import { authMw } from './mw';\n"
        "const app = new Hono();\n"
        "app.use('/api/*', authMw);\n"
        "app.get('/api/secret', (c) => c.json({ ok: true }));\n"
        "export default app;\n"
    )

    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, tier2_only=True)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path, read_only=True) as store:
        eps = [
            ep for ep in store.get_entrypoint_records() if ep["route_or_trigger"] == "/api/secret"
        ]
        assert len(eps) == 1
        assert json.loads(eps[0]["auth_evidence"]) == ["src/mw.ts:3"]
        assert login_proof(eps[0], lang="typescript") == "rule:typescript.login src/mw.ts:3"
