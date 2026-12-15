"""Tests for CommonJS require() import refs and exports/module.exports symbols."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.boundaries import _collect_boundaries
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_files(tmp_path: Path, files: dict[str, str]):
    paths: list[Path] = []
    for rel, content in files.items():
        full = tmp_path / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        paths.append(full)
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:root",
        name="root",
        language="typescript",
        root_dir=tmp_path,
        files=paths,
    )
    return plugin.index_unit_tier2(unit)


def test_cjs_exports_and_require_call_resolution(tmp_path: Path) -> None:
    """exports.<fn> and module.exports symbols are extracted and resolved via require()."""
    result = _index_files(
        tmp_path,
        {
            "server/check-version.js": (
                "exports.startInterval = () => {\n"
                "    return true;\n"
                "};\n"
                "module.exports.checkNow = function() {\n"
                "    return false;\n"
                "};\n"
            ),
            "server/utils.js": (
                "module.exports = {\n"
                "    formatLog: (msg) => msg,\n"
                "    Logger: class {\n"
                "        write(msg) { return msg; }\n"
                "    },\n"
                "};\n"
            ),
            "server/database.js": (
                "module.exports = class Database {\n    connect() { return 1; }\n};\n"
            ),
            "server/server.js": (
                'const { startInterval } = require("./check-version");\n'
                'const { checkNow: verifyNow } = require("./check-version");\n'
                'const utils = require("./utils");\n'
                'const Database = require("./database");\n'
                'const formatLog = require("./utils").formatLog;\n'
                "startInterval();\n"
                "verifyNow();\n"
                "utils.Logger;\n"
                "Database.connect();\n"
                'formatLog("ok");\n'
            ),
        },
    )

    fqnames = {s["fqname"] for s in result.symbols}
    assert "server.check-version.startInterval" in fqnames
    assert "server.check-version.checkNow" in fqnames
    assert "server.utils.formatLog" in fqnames
    assert "server.utils.Logger" in fqnames
    assert "server.utils.Logger.write" in fqnames
    assert "server.database.Database" in fqnames
    assert "server.database.Database.connect" in fqnames

    server_calls = {
        r["symbol_fqname"]
        for r in result.references
        if r["file_path"] == "server/server.js" and r["ref_kind"] == "call"
    }
    assert "server.check-version.startInterval" in server_calls
    assert "server.check-version.checkNow" in server_calls
    assert "server.database.Database.connect" in server_calls
    assert "server.utils.formatLog" in server_calls

    server_imports = {
        r["symbol_fqname"]
        for r in result.references
        if r["file_path"] == "server/server.js" and r["ref_kind"] == "import"
    }
    assert "server.check-version.startInterval" in server_imports
    assert "server.utils" in server_imports


def test_cjs_external_require_emits_import_refs_and_datastores(tmp_path: Path) -> None:
    """External require() calls emit unresolved_refs(ref_kind='import') and datastore edges."""
    result = _index_files(
        tmp_path,
        {
            "server/database.js": (
                'const knex = require("knex");\n'
                'const mysql = require("mysql2");\n'
                'const sqlite3 = require("sqlite3");\n'
                'require("dotenv");\n'
                'const Router = require("express").Router;\n'
                "function initDb() {\n"
                "    return { knex, mysql, sqlite3, Router };\n"
                "}\n"
                "module.exports = { initDb };\n"
            ),
        },
    )

    import_unres = {
        r["raw_symbol"]
        for r in result.unresolved_refs
        if r["file_path"] == "server/database.js" and r["ref_kind"] == "import"
    }
    assert {"knex", "mysql2", "sqlite3", "dotenv", "express"} <= import_unres

    boundaries, _candidates = _collect_boundaries(
        result.references,
        result.unresolved_refs,
        {"server/database.js": result.symbols},
        {s["fqname"]: s for s in result.symbols},
        eco_by_file={"server/database.js": "npm"},
    )
    assert {"ds:knex", "ds:mysql", "ds:sqlite"} <= set(boundaries)


def test_cjs_extensions_and_express_app_pattern(tmp_path: Path) -> None:
    """Relative .cjs imports and CJS Express router/handler wiring work end-to-end."""
    result = _index_files(
        tmp_path,
        {
            "lib/auth.cjs": ("module.exports = function verifyToken() {\n    return true;\n};\n"),
            "routes/articles.js": (
                'const express = require("express");\n'
                'const verifyToken = require("../lib/auth");\n'
                "const router = express.Router();\n"
                "function listArticles(req, res) {\n"
                "    verifyToken();\n"
                "    res.json([]);\n"
                "}\n"
                'router.get("/articles", listArticles);\n'
                "module.exports = router;\n"
            ),
        },
    )

    fqnames = {s["fqname"] for s in result.symbols}
    assert "lib.auth.verifyToken" in fqnames

    imports = {
        r["symbol_fqname"]
        for r in result.references
        if r["file_path"] == "routes/articles.js" and r["ref_kind"] == "import"
    }
    assert "lib.auth.verifyToken" in imports

    calls = {
        r["symbol_fqname"]
        for r in result.references
        if r["file_path"] == "routes/articles.js" and r["ref_kind"] == "call"
    }
    assert "lib.auth.verifyToken" in calls

    routes = {(e["method"], e["route_or_trigger"], e["symbol_fqname"]) for e in result.entrypoints}
    assert ("GET", "/articles", "routes.articles.listArticles") in routes


def test_cjs_dynamic_require_binding_shadows_repo_symbol(tmp_path: Path) -> None:
    """A non-literal require() still binds its local name, so calls don't hit repo symbols."""
    result = _index_files(
        tmp_path,
        {
            "server/handler.js": (
                "function handler() {\n    return 1;\n}\nmodule.exports = handler;\n"
            ),
            "server/app.js": (
                'const path = require("path");\n'
                'const handler = require(path.join(__dirname, "plugins", "h"));\n'
                "handler();\n"
            ),
        },
    )

    app_targets = {
        r["symbol_fqname"]
        for r in result.references
        if r["file_path"] == "server/app.js" and r.get("symbol_fqname")
    }
    assert "server.handler.handler" not in app_targets


def test_cjs_default_require_singleton_uses_case_insensitive_class(tmp_path: Path) -> None:
    """A singleton built from a lowercase default require binds to the module's class."""
    result = _index_files(
        tmp_path,
        {
            "server/database.js": (
                "module.exports = class Database {\n    connect() { return 1; }\n};\n"
            ),
            "server/db.js": (
                'const database = require("./database");\n'
                "const db = new database();\n"
                "module.exports = { db };\n"
            ),
            "server/app.js": ('const { db } = require("./db");\ndb.connect();\n'),
        },
    )

    app_targets = {
        r["symbol_fqname"]
        for r in result.references
        if r["file_path"] == "server/app.js" and r.get("symbol_fqname")
    }
    assert "server.database.Database.connect" in app_targets


def test_cjs_anonymous_default_export_resolves_through_require(tmp_path: Path) -> None:
    """``module.exports = () => ...`` is reachable via any local name bound by require()."""
    result = _index_files(
        tmp_path,
        {
            "lib/auth.js": "module.exports = () => true;\n",
            "server/app.js": ('const verify = require("../lib/auth");\nverify();\n'),
        },
    )

    assert "lib.auth.default" in {s["fqname"] for s in result.symbols}
    app_refs = {
        (r["ref_kind"], r.get("symbol_fqname"))
        for r in result.references
        if r["file_path"] == "server/app.js"
    }
    assert ("import", "lib.auth.default") in app_refs
    assert ("call", "lib.auth.default") in app_refs


def test_cjs_named_default_export_resolves_under_different_local_name(tmp_path: Path) -> None:
    """``require()`` yields ``module.exports`` itself, whatever local name binds it."""
    result = _index_files(
        tmp_path,
        {
            "lib/auth.js": "module.exports = function verifyToken() {\n    return true;\n};\n",
            "lib/repo.js": (
                "class UserRepo {\n    find() { return 1; }\n}\nmodule.exports = UserRepo;\n"
            ),
            "server/app.js": (
                'const verify = require("../lib/auth");\n'
                'const Repo = require("../lib/repo");\n'
                "verify();\n"
                "Repo.find();\n"
            ),
        },
    )

    app_refs = {
        (r["ref_kind"], r.get("symbol_fqname"))
        for r in result.references
        if r["file_path"] == "server/app.js"
    }
    assert ("import", "lib.auth.verifyToken") in app_refs
    assert ("import", "lib.repo.UserRepo") in app_refs
    assert ("call", "lib.auth.verifyToken") in app_refs
    assert ("call", "lib.repo.UserRepo.find") in app_refs
