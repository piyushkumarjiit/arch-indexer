from __future__ import annotations

import json
from pathlib import Path

import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Parser

from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.facts.extract import extract_facts
from arch_indexer.indexer import run_index
from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers
from arch_indexer.plugins.base import build_name_table


def _parse_py(src: bytes):
    return Parser(Language(tspython.language())).parse(src)


def _parse_ts(src: bytes):
    return Parser(Language(tstypescript.language_typescript())).parse(src)


def test_build_name_table_excludes_test_files() -> None:
    files = [
        {"path": "app/service.py", "module": "app.service"},
        {"path": "tests/test_unit_queue.py", "module": "tests.test_unit_queue"},
        {"path": "web/src/App.test.ts", "module": "web.src.App.test"},
    ]
    symbols = [
        {
            "file_path": "app/service.py",
            "kind": "function",
            "name": "process_item",
            "fqname": "app.service.process_item",
        },
        {
            "file_path": "tests/test_unit_queue.py",
            "kind": "function",
            "name": "r",
            "fqname": "tests.test_unit_queue.r",
        },
        {
            "file_path": "web/src/App.test.ts",
            "kind": "function",
            "name": "mockHelper",
            "fqname": "web.src.App.test.mockHelper",
        },
    ]

    table = build_name_table(symbols, files)

    assert table == {"process_item": "app.service.process_item"}
    assert "r" not in table
    assert "mockHelper" not in table


def test_extract_skips_global_name_fallback_for_params_and_locals() -> None:
    src = """\
def shadowed_param(r):
    dispatch(r)

def shadowed_local():
    r = 1
    dispatch(r)

def shadowed_for_and_with(items):
    for item in items:
        dispatch(item)
    with open_ctx() as ctx:
        dispatch(ctx)

def unshadowed():
    dispatch(real_handler)
"""
    known = {
        "app.mod.shadowed_param",
        "app.mod.shadowed_local",
        "app.mod.shadowed_for_and_with",
        "app.mod.unshadowed",
        "other.mod.r",
        "other.mod.item",
        "other.mod.ctx",
        "other.mod.real_handler",
    }
    names = {
        "r": "other.mod.r",
        "item": "other.mod.item",
        "ctx": "other.mod.ctx",
        "real_handler": "other.mod.real_handler",
    }
    src_bytes = src.encode("utf-8")
    rows = extract_facts(
        "python",
        "app/mod.py",
        src_bytes,
        _parse_py(src_bytes),
        "app.mod",
        known_fqnames=known,
        known_names=names,
    )

    reg_by_enclosing: dict[str, list[str]] = {}
    for row in rows:
        if row["kind"] != "register":
            continue
        enclosing = row["enclosing_fqname"] or ""
        reg_by_enclosing.setdefault(enclosing, []).append(row["args_json"] or "")

    assert "app.mod.shadowed_param" not in reg_by_enclosing
    assert "app.mod.shadowed_local" not in reg_by_enclosing
    assert "app.mod.shadowed_for_and_with" not in reg_by_enclosing
    assert len(reg_by_enclosing.get("app.mod.unshadowed", [])) == 1
    assert "other.mod.real_handler" in reg_by_enclosing["app.mod.unshadowed"][0]


def test_extract_ts_skips_global_name_fallback_for_locals_and_params() -> None:
    src = """\
function run(cb: unknown) {
  const localFn = () => {};
  register(cb);
  register(localFn);
  register(realGlobal);
}
"""
    known = {"web.app.run", "other.mod.cb", "other.mod.localFn", "other.mod.realGlobal"}
    names = {
        "cb": "other.mod.cb",
        "localFn": "other.mod.localFn",
        "realGlobal": "other.mod.realGlobal",
    }
    src_bytes = src.encode("utf-8")
    rows = extract_facts(
        "typescript",
        "web/app.ts",
        src_bytes,
        _parse_ts(src_bytes),
        "web.app",
        known_fqnames=known,
        known_names=names,
    )
    reg_args = [r["args_json"] or "" for r in rows if r["kind"] == "register"]

    assert len(reg_args) == 1
    assert "other.mod.realGlobal" in reg_args[0]


def test_run_index_isolates_registers_from_test_callees(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "tasks.py").write_text(
        "def real_task(x):\n    return x\n",
        encoding="utf-8",
    )
    (repo / "app" / "worker.py").write_text(
        "from app.tasks import real_task\n"
        "from tests.test_unit_queue import r as imported_fixture\n\n"
        "def enqueue(fn):\n"
        "    return fn\n\n"
        "def process_job(r):\n"
        "    enqueue(r)\n"
        "    enqueue(real_task)\n"
        "    enqueue(imported_fixture)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "tests" / "test_unit_queue.py").write_text(
        "def r():\n    return 'fixture'\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(
        repo,
        offline=True,
        force_full=True,
        include_tests=False,
        cache_dir=cache_dir,
    )
    assert rc in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db) as store:
        reg_edges = store.conn.execute(
            "SELECT caller_fqname, callee_fqname FROM call_edges WHERE edge_kind = 'registers'"
        ).fetchall()

    pairs = {(r["caller_fqname"], r["callee_fqname"]) for r in reg_edges}
    assert ("app.worker.process_job", "app.tasks.real_task") in pairs
    assert not any(callee.startswith("tests.") for _caller, callee in pairs)


def test_ai_audit_test_import_does_not_exempt_unwired_handler(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    cache_paths.ensure_dirs()

    with IndexStore(cache_paths.index_db) as store:
        store.conn.execute(
            'INSERT INTO "references" (symbol_fqname, file_path, line, col, ref_kind) '
            "VALUES (?, ?, ?, ?, ?)",
            ("backend.routes.imported_only", "tests/test_concurrency.py", 5, 1, "import"),
        )
        store.conn.execute(
            'INSERT INTO "references" (symbol_fqname, file_path, line, col, ref_kind) '
            "VALUES (?, ?, ?, ?, ?)",
            ("backend.routes.called_in_test", "tests/test_concurrency.py", 12, 5, "call"),
        )
        store.conn.commit()

    graph = {
        "nodes": [
            {
                "id": "be:imported_only",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 10,
                "symbol": "imported_only",
                "metadata": {
                    "kind": "http",
                    "method": "POST",
                    "route": "/api/alpr/search",
                    "symbol_fqname": "backend.routes.imported_only",
                },
            },
            {
                "id": "be:called_in_test",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 20,
                "symbol": "called_in_test",
                "metadata": {
                    "kind": "http",
                    "method": "GET",
                    "route": "/api/assets/{id}",
                    "symbol_fqname": "backend.routes.called_in_test",
                },
            },
        ],
        "edges": [],
    }

    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert [r["symbol_fqname"] for r in report["unwired_handlers"]] == [
        "backend.routes.imported_only"
    ]

    docs_dir = repo / "docs"
    docs_dir.mkdir()
    (docs_dir / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    handlers = ReadOnlyMcpHandlers(repo, docs_dir="docs", cache_dir=cache_dir)
    try:
        mcp_report = handlers.dispatch("dead_routes", {})
    finally:
        handlers.close()
    assert [r["symbol_fqname"] for r in mcp_report["unwired_be_routes"]] == [
        "backend.routes.imported_only"
    ]
