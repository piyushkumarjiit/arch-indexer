# SPDX-License-Identifier: FSL-1.1-ALv2
"""Metamorphic semantic invariance tests for harmless edits (rename, reformat, move)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory
from arch_indexer.store import IndexStore

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
PYTHON_ROUTES_FIXTURE = FIXTURES_DIR / "python_routes"

_LINE_SUFFIX_RE = re.compile(r"#L\d+$")


def _normalize_handler(handler: str | None) -> str:
    if not handler:
        return ""
    return _LINE_SUFFIX_RE.sub("#L?", handler)


def _snapshot_repo(repo: Path, cache: Path) -> dict[str, Any]:
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    with IndexStore(paths.index_db) as store:
        inv = build_inventory(store.conn, graph=graph)

    routes: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in inv["items"]:
        key = (
            str(item["kind"]),
            str(item["method"]),
            str(item["route_or_trigger"]),
        )
        assert key not in routes, f"Duplicate route key {key!r} in {repo}"
        routes[key] = {
            "handler": _normalize_handler(item.get("symbol_fqname")),
            "login_status": str(item["login_status"]),
            "data_stores": tuple(sorted(item["data_stores"])),
        }

    repo_data_stores = tuple(sorted(str(ds["id"]) for ds in graph.get("data_stores", [])))
    return {
        "routes": routes,
        "repo_data_stores": repo_data_stores,
    }


def _assert_invariance(
    baseline: dict[str, Any],
    transformed: dict[str, Any],
    *,
    renamed_handlers: dict[str, str] | None = None,
) -> None:
    assert set(transformed["routes"]) == set(baseline["routes"]), (
        f"Route set changed: {set(baseline['routes']) ^ set(transformed['routes'])}"
    )
    assert transformed["repo_data_stores"] == baseline["repo_data_stores"]

    renames = renamed_handlers or {}
    for key, base_info in baseline["routes"].items():
        trans_info = transformed["routes"][key]
        expected_handler = renames.get(base_info["handler"], base_info["handler"])
        assert trans_info["handler"] == expected_handler, (
            f"Handler mismatch for {key}: "
            f"expected {expected_handler!r}, got {trans_info['handler']!r}"
        )
        assert {base_info["login_status"], trans_info["login_status"]} != {
            "protected",
            "public",
        }, f"Login status flipped between protected and public for {key}"
        assert trans_info["login_status"] == base_info["login_status"], (
            f"Login status changed for {key}: "
            f"{base_info['login_status']!r} -> {trans_info['login_status']!r}"
        )
        assert trans_info["data_stores"] == base_info["data_stores"], (
            f"Data stores changed for {key}: "
            f"{base_info['data_stores']!r} -> {trans_info['data_stores']!r}"
        )


def _prepare_python_routes_repo(dest: Path) -> None:
    shutil.copytree(PYTHON_ROUTES_FIXTURE, dest)
    deps_path = dest / "api" / "deps.py"
    deps_path.write_text(
        "import sqlite3\n"
        + deps_path.read_text(encoding="utf-8")
        + "\n\ndef record_audit(name: str):\n"
        + '    conn = sqlite3.connect("app.db")\n'
        + '    conn.execute("SELECT 1")\n',
        encoding="utf-8",
    )
    main_path = dest / "api" / "main.py"
    main_txt = main_path.read_text(encoding="utf-8")
    main_txt = main_txt.replace(
        "from api.deps import get_current_user, get_user_service, oauth2_scheme, require_admin",
        "from api.deps import (\n"
        "    get_current_user,\n"
        "    get_user_service,\n"
        "    oauth2_scheme,\n"
        "    record_audit,\n"
        "    require_admin,\n"
        ")",
    )
    main_txt = main_txt.replace("    return user\n", "    record_audit(user)\n    return user\n")
    main_path.write_text(main_txt, encoding="utf-8")


def _prepare_ts_express_nestjs_repo(dest: Path) -> None:
    dest.mkdir()
    (dest / "package.json").write_text(
        json.dumps(
            {
                "name": "ts-metamorphic-fixture",
                "dependencies": {
                    "express": "^4.18.0",
                    "better-sqlite3": "^9.0.0",
                    "@nestjs/common": "^10.0.0",
                },
            }
        ),
        encoding="utf-8",
    )
    (dest / "server.ts").write_text(
        'import express from "express";\n'
        'import Database from "better-sqlite3";\n\n'
        "const app = express();\n"
        'const db = new Database("app.db");\n\n'
        "function requireSession(req: any, res: any, next: any) {\n"
        "  if (!req.session?.user) {\n"
        '    return res.status(401).json({ error: "unauthorized" });\n'
        "  }\n"
        "  next();\n"
        "}\n\n"
        "function sanitize(value: string): string {\n"
        '  return value.replace(/[^a-zA-Z0-9_-]/g, "");\n'
        "}\n\n"
        "function validateBody(req: any, res: any, next: any) {\n"
        "  if (!req.body?.name) {\n"
        '    return res.status(400).json({ error: "bad input" });\n'
        "  }\n"
        "  next();\n"
        "}\n\n"
        "function saveItem(itemName: string): void {\n"
        '  db.prepare("INSERT INTO items (name) VALUES (?)").run(itemName);\n'
        "}\n\n"
        'app.post("/items", requireSession, (req: any, res: any) => {\n'
        "  const name = req.body.name;\n"
        "  saveItem(name);\n"
        "  res.json({ ok: true });\n"
        "});\n\n"
        'app.post("/safe", validateBody, (req: any, res: any) => {\n'
        "  const safeName = sanitize(req.body.name);\n"
        "  saveItem(safeName);\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    (dest / "users.controller.ts").write_text(
        'import { Controller, Get, UseGuards } from "@nestjs/common";\n\n'
        "class AuthGuard {\n"
        "  canActivate() {\n"
        "    return false;\n"
        "  }\n"
        "}\n\n"
        '@Controller("users")\n'
        "export class UsersController {\n"
        '  @Get("public")\n'
        "  listPublic() {\n"
        "    return [];\n"
        "  }\n\n"
        "  @UseGuards(AuthGuard)\n"
        '  @Get("protected")\n'
        "  listProtected() {\n"
        "    return [];\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )


def test_python_routes_rename_reformat_and_move(tmp_path: Path) -> None:
    base_repo = tmp_path / "py_base"
    _prepare_python_routes_repo(base_repo)
    base = _snapshot_repo(base_repo, tmp_path / "py_base_cache")

    # Sanity-check fixture covers protected, public, not_determined, and data store.
    statuses = {info["login_status"] for info in base["routes"].values()}
    assert {"protected", "public", "not_determined"} <= statuses
    assert base["repo_data_stores"] == ("ds:sqlite",)
    assert base["routes"][("http", "GET", "/me")]["login_status"] == "protected"
    assert base["routes"][("http", "GET", "/me")]["data_stores"] == ("ds:sqlite",)
    assert base["routes"][("http", "GET", "/admin")]["login_status"] == "protected"
    assert base["routes"][("http", "GET", "/admin")]["data_stores"] == ()

    # 1. Alpha-rename guards, handlers, and local names consistently.
    ren_repo = tmp_path / "py_ren"
    shutil.copytree(base_repo, ren_repo)
    replacements = [
        ("get_current_user", "verify_session"),
        ("require_admin", "gate_staff"),
        ("oauth2_scheme", "bearer_gate"),
        ("get_user_service", "make_repo"),
        ("record_audit", "write_log"),
        ("def me(", "def profile("),
        ("def admin(", "def dashboard("),
        ("def services(", "def catalog("),
        ("def list_users(", "def fetch_accounts("),
        ("def create_user(", "def add_account("),
        ("def login(", "def sign_in("),
    ]
    for rel in (
        "api/deps.py",
        "api/main.py",
        "api/routes/views.py",
        "api/routes/admin.py",
        "flaskapp/views.py",
    ):
        p = ren_repo / rel
        txt = p.read_text(encoding="utf-8")
        for old, new in replacements:
            txt = txt.replace(old, new)
        p.write_text(txt, encoding="utf-8")
    ren = _snapshot_repo(ren_repo, tmp_path / "py_ren_cache")
    _assert_invariance(
        base,
        ren,
        renamed_handlers={
            "api.main.me": "api.main.profile",
            "api.main.admin": "api.main.dashboard",
            "api.main.services": "api.main.catalog",
            "api.routes.views.list_users": "api.routes.views.fetch_accounts",
            "api.routes.admin.create_user": "api.routes.admin.add_account",
            "flaskapp.views.login": "flaskapp.views.sign_in",
        },
    )

    # 2. Reformat: multi-line calls, trailing commas, comments, single quotes.
    fmt_repo = tmp_path / "py_fmt"
    shutil.copytree(base_repo, fmt_repo)
    (fmt_repo / "api" / "main.py").write_text(
        "# Reformatted FastAPI entrypoint\n"
        "from typing import Annotated\n\n"
        "from fastapi import (\n"
        "    Depends,\n"
        "    FastAPI,\n"
        "    Security,\n"
        ")\n\n"
        "from api.deps import (\n"
        "    get_current_user,\n"
        "    get_user_service,\n"
        "    oauth2_scheme,\n"
        "    record_audit,\n"
        "    require_admin,\n"
        ")\n"
        "from api.routes import users\n\n"
        "app = FastAPI()\n"
        "app.include_router(\n"
        "    users,\n"
        ")\n\n\n"
        "@app.get(\n"
        "    '/me',\n"
        ")\n"
        "def me(\n"
        "    svc: Annotated[object, Depends(get_user_service)],\n"
        "    user: Annotated[str, Depends(get_current_user)],\n"
        "):\n"
        "    record_audit(\n"
        "        user,\n"
        "    )\n"
        "    return user\n\n\n"
        "@app.get(\n"
        "    '/admin',\n"
        "    dependencies=[\n"
        "        Depends(require_admin),\n"
        "    ],\n"
        ")\n"
        "def admin(\n"
        "    token: Annotated[str, Security(oauth2_scheme)],\n"
        "):\n"
        "    return token\n\n\n"
        "@app.get('/services')\n"
        "def services(\n"
        "    svc: Annotated[object, Depends(get_user_service)],\n"
        "):\n"
        "    return svc\n",
        encoding="utf-8",
    )
    fmt = _snapshot_repo(fmt_repo, tmp_path / "py_fmt_cache")
    _assert_invariance(base, fmt)

    # 3. Move guard + data-store helper to another module with imports.
    mov_repo = tmp_path / "py_mov"
    shutil.copytree(base_repo, mov_repo)
    (mov_repo / "api" / "guards.py").write_text(
        "import sqlite3\n"
        "from typing import Annotated\n\n"
        "from fastapi import Depends\n"
        "from fastapi.security import OAuth2PasswordBearer\n\n"
        'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")\n\n\n'
        "def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):\n"
        "    return token\n\n\n"
        "def record_audit(name: str):\n"
        '    conn = sqlite3.connect("app.db")\n'
        '    conn.execute("SELECT 1")\n',
        encoding="utf-8",
    )
    (mov_repo / "api" / "deps.py").write_text(
        "from typing import Annotated\n\n"
        "from fastapi import Depends\n\n"
        "from api.guards import get_current_user, oauth2_scheme, record_audit\n\n\n"
        "def get_user_service():\n"
        "    return object()\n\n\n"
        "def require_admin(user: Annotated[str, Depends(get_current_user)]):\n"
        "    return user\n",
        encoding="utf-8",
    )
    main_mov = (mov_repo / "api" / "main.py").read_text(encoding="utf-8")
    main_mov = main_mov.replace(
        "from api.deps import (\n"
        "    get_current_user,\n"
        "    get_user_service,\n"
        "    oauth2_scheme,\n"
        "    record_audit,\n"
        "    require_admin,\n"
        ")",
        "from api.deps import get_user_service, require_admin\n"
        "from api.guards import get_current_user, oauth2_scheme, record_audit",
    )
    (mov_repo / "api" / "main.py").write_text(main_mov, encoding="utf-8")
    mov = _snapshot_repo(mov_repo, tmp_path / "py_mov_cache")
    _assert_invariance(base, mov)


def test_ts_express_nestjs_rename_reformat_and_move(tmp_path: Path) -> None:
    base_repo = tmp_path / "ts_base"
    _prepare_ts_express_nestjs_repo(base_repo)
    base = _snapshot_repo(base_repo, tmp_path / "ts_base_cache")

    statuses = {info["login_status"] for info in base["routes"].values()}
    assert {"protected", "public", "not_determined"} <= statuses
    assert base["repo_data_stores"] == ("ds:sqlite",)
    assert base["routes"][("http", "POST", "/items")]["login_status"] == "protected"
    assert base["routes"][("http", "POST", "/items")]["data_stores"] == ("ds:sqlite",)
    assert base["routes"][("http", "POST", "/safe")]["data_stores"] == ("ds:sqlite",)
    assert base["routes"][("http", "GET", "/users/public")]["login_status"] == "public"
    assert base["routes"][("http", "GET", "/users/protected")]["login_status"] == "protected"

    # 1. Alpha-rename guards, handlers, local names, and controller/methods.
    ren_repo = tmp_path / "ts_ren"
    shutil.copytree(base_repo, ren_repo)
    srv = (ren_repo / "server.ts").read_text(encoding="utf-8")
    for old, new in [
        ("requireSession", "checkGate"),
        ("validateBody", "authValidation"),
        ("saveItem", "persistRecord"),
        ("sanitize", "cleanText"),
        ("const db =", "const sqliteStore ="),
        ("db.prepare", "sqliteStore.prepare"),
        ("const app =", "const httpApp ="),
        ("app.post", "httpApp.post"),
        ("itemName", "recordTitle"),
    ]:
        srv = srv.replace(old, new)
    (ren_repo / "server.ts").write_text(srv, encoding="utf-8")

    ctrl = (ren_repo / "users.controller.ts").read_text(encoding="utf-8")
    for old, new in [
        ("AuthGuard", "GateGuard"),
        ("UsersController", "AccountsController"),
        ("listPublic", "fetchOpen"),
        ("listProtected", "fetchGuarded"),
    ]:
        ctrl = ctrl.replace(old, new)
    (ren_repo / "users.controller.ts").write_text(ctrl, encoding="utf-8")

    ren = _snapshot_repo(ren_repo, tmp_path / "ts_ren_cache")
    _assert_invariance(
        base,
        ren,
        renamed_handlers={
            "users.controller.UsersController.listPublic": (
                "users.controller.AccountsController.fetchOpen"
            ),
            "users.controller.UsersController.listProtected": (
                "users.controller.AccountsController.fetchGuarded"
            ),
        },
    )

    # 2. Reformat: multi-line calls, trailing commas, comments, single quotes.
    fmt_repo = tmp_path / "ts_fmt"
    shutil.copytree(base_repo, fmt_repo)
    (fmt_repo / "server.ts").write_text(
        "// Reformatted Express server\n"
        "import express from 'express'\n"
        "import Database from 'better-sqlite3'\n\n"
        "const app = express()\n"
        "const db = new Database('app.db')\n\n"
        "function requireSession(\n"
        "  req: any,\n"
        "  res: any,\n"
        "  next: any,\n"
        ") {\n"
        "  if (!req.session?.user) {\n"
        "    return res.status(401).json({ error: 'unauthorized' })\n"
        "  }\n"
        "  next()\n"
        "}\n\n"
        "function sanitize(value: string): string {\n"
        "  return value.replace(/[^a-zA-Z0-9_-]/g, '')\n"
        "}\n\n"
        "function validateBody(\n"
        "  req: any,\n"
        "  res: any,\n"
        "  next: any,\n"
        ") {\n"
        "  if (!req.body?.name) {\n"
        "    return res.status(400).json({ error: 'bad input' })\n"
        "  }\n"
        "  next()\n"
        "}\n\n"
        "function saveItem(itemName: string): void {\n"
        "  db.prepare(\n"
        "    'INSERT INTO items (name) VALUES (?)',\n"
        "  ).run(itemName)\n"
        "}\n\n"
        "app.post(\n"
        "  '/items',\n"
        "  requireSession,\n"
        "  (req: any, res: any) => {\n"
        "    const name = req.body.name\n"
        "    saveItem(name)\n"
        "    res.json({ ok: true })\n"
        "  },\n"
        ")\n\n"
        "app.post(\n"
        "  '/safe',\n"
        "  validateBody,\n"
        "  (req: any, res: any) => {\n"
        "    const safeName = sanitize(req.body.name)\n"
        "    saveItem(safeName)\n"
        "    res.json({ ok: true })\n"
        "  },\n"
        ")\n",
        encoding="utf-8",
    )
    fmt = _snapshot_repo(fmt_repo, tmp_path / "ts_fmt_cache")
    _assert_invariance(base, fmt)

    # 3. Move guard + DB client/helper to separate modules with imports.
    mov_repo = tmp_path / "ts_mov"
    shutil.copytree(base_repo, mov_repo)
    (mov_repo / "db.ts").write_text(
        'import Database from "better-sqlite3";\nexport const db = new Database("app.db");\n',
        encoding="utf-8",
    )
    (mov_repo / "helpers.ts").write_text(
        'import { db } from "./db";\n\n'
        "export function requireSession(req: any, res: any, next: any) {\n"
        "  if (!req.session?.user) {\n"
        '    return res.status(401).json({ error: "unauthorized" });\n'
        "  }\n"
        "  next();\n"
        "}\n\n"
        "export function saveItem(itemName: string): void {\n"
        '  db.prepare("INSERT INTO items (name) VALUES (?)").run(itemName);\n'
        "}\n",
        encoding="utf-8",
    )
    (mov_repo / "server.ts").write_text(
        'import express from "express";\n'
        'import { requireSession, saveItem } from "./helpers";\n\n'
        "const app = express();\n\n"
        "function sanitize(value: string): string {\n"
        '  return value.replace(/[^a-zA-Z0-9_-]/g, "");\n'
        "}\n\n"
        "function validateBody(req: any, res: any, next: any) {\n"
        "  if (!req.body?.name) {\n"
        '    return res.status(400).json({ error: "bad input" });\n'
        "  }\n"
        "  next();\n"
        "}\n\n"
        'app.post("/items", requireSession, (req: any, res: any) => {\n'
        "  saveItem(req.body.name);\n"
        "  res.json({ ok: true });\n"
        "});\n\n"
        'app.post("/safe", validateBody, (req: any, res: any) => {\n'
        "  saveItem(sanitize(req.body.name));\n"
        "  res.json({ ok: true });\n"
        "});\n",
        encoding="utf-8",
    )
    mov = _snapshot_repo(mov_repo, tmp_path / "ts_mov_cache")
    _assert_invariance(base, mov)


def test_js_commonjs_rename_and_move_helper(tmp_path: Path) -> None:
    base_repo = tmp_path / "js_base"
    base_repo.mkdir()
    (base_repo / "package.json").write_text(
        json.dumps({"name": "js-app", "dependencies": {"express": "^4.18.0"}}),
        encoding="utf-8",
    )
    (base_repo / "server.js").write_text(
        'const express = require("express");\n'
        "const app = express();\n"
        "function requireSession(req, res, next) {\n"
        "  if (!req.session?.user) {\n"
        '    return res.status(401).json({ error: "unauthorized" });\n'
        "  }\n"
        "  next();\n"
        "}\n"
        'app.post("/items", requireSession, (req, res) => { res.json({ ok: true }); });\n'
        'app.get("/ping", (req, res) => { res.json({ ok: true }); });\n',
        encoding="utf-8",
    )
    base = _snapshot_repo(base_repo, tmp_path / "js_base_cache")
    assert set(base["routes"]) == {
        ("http", "POST", "/items"),
        ("http", "GET", "/ping"),
    }
    assert base["routes"][("http", "POST", "/items")]["login_status"] == "protected"
    assert base["routes"][("http", "GET", "/ping")]["login_status"] == "not_determined"

    mov_repo = tmp_path / "js_mov"
    mov_repo.mkdir()
    (mov_repo / "package.json").write_text(
        json.dumps({"name": "js-app", "dependencies": {"express": "^4.18.0"}}),
        encoding="utf-8",
    )
    (mov_repo / "helpers.js").write_text(
        "function checkGate(req, res, next) {\n"
        "  if (!req.session?.user) {\n"
        '    return res.status(401).json({ error: "unauthorized" });\n'
        "  }\n"
        "  next();\n"
        "}\n"
        "module.exports = { checkGate };\n",
        encoding="utf-8",
    )
    (mov_repo / "server.js").write_text(
        'const express = require("express");\n'
        'const { checkGate } = require("./helpers");\n'
        "const app = express();\n"
        'app.post("/items", checkGate, (req, res) => { res.json({ ok: true }); });\n'
        'app.get("/ping", (req, res) => { res.json({ ok: true }); });\n',
        encoding="utf-8",
    )
    mov = _snapshot_repo(mov_repo, tmp_path / "js_mov_cache")
    _assert_invariance(base, mov)


def test_ts_prisma_client_rename_invariance(tmp_path: Path) -> None:
    def _write_prisma_repo(dest: Path, var_name: str) -> None:
        dest.mkdir()
        (dest / "package.json").write_text(
            json.dumps(
                {
                    "name": "prisma-app",
                    "dependencies": {
                        "express": "^4.18.0",
                        "@prisma/client": "^5.0.0",
                    },
                }
            ),
            encoding="utf-8",
        )
        (dest / "server.ts").write_text(
            'import express from "express";\n'
            'import { PrismaClient } from "@prisma/client";\n\n'
            "const app = express();\n"
            f"const {var_name} = new PrismaClient();\n\n"
            "function listUsers() {\n"
            f"  return {var_name}.user.findMany();\n"
            "}\n\n"
            'app.get("/users", (req: any, res: any) => {\n'
            "  res.json(listUsers());\n"
            "});\n",
            encoding="utf-8",
        )

    base_repo = tmp_path / "prisma_base"
    _write_prisma_repo(base_repo, "prisma")
    base = _snapshot_repo(base_repo, tmp_path / "prisma_base_cache")
    assert set(base["routes"]) == {("http", "GET", "/users")}
    assert base["repo_data_stores"] == ("ds:prisma",)
    assert base["routes"][("http", "GET", "/users")]["data_stores"] == ("ds:prisma",)

    ren_repo = tmp_path / "prisma_ren"
    _write_prisma_repo(ren_repo, "store")
    ren = _snapshot_repo(ren_repo, tmp_path / "prisma_ren_cache")
    assert set(ren["routes"]) == {("http", "GET", "/users")}
    assert ren["routes"][("http", "GET", "/users")]["login_status"] == (
        base["routes"][("http", "GET", "/users")]["login_status"]
    )
    with pytest.raises(
        AssertionError,
        match=r"Data stores changed for \('http', 'GET', '/users'\): \('ds:prisma',\) -> \(\)",
    ):
        _assert_invariance(base, ren)
