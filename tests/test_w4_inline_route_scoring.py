# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-1: inline-handler exact-line route scoring, store canonical aliases,
and layered path-guard LHS tightening.
"""

from __future__ import annotations

from pathlib import Path

from arch_indexer.bench.score import _score_http_routes, score_repo
from arch_indexer.cli import main
from arch_indexer.graph import load_graph


def _index_entrypoints(tmp_path: Path, repo: Path) -> dict[str, dict]:
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    return {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}


def test_inline_module_line_and_block_anonymous_route_matching() -> None:
    key_routes = [
        {
            "method": "GET",
            "path": "/api/status",
            "handler_symbol": "anonymous@api-router.js:347",
            "file": "server/api-router.js",
            "line": 347,
        },
        {
            "method": "POST",
            "path": "/api/submit",
            "handler_symbol": "anonymous@api-router.js:360",
            "file": "server/api-router.js",
            "line": 360,
        },
        {
            "method": "GET",
            "path": "/health",
            "handler_symbol": "<anonymous>",
            "file": "src/router.ts",
            "line": 12,
        },
    ]
    emitted_routes = [
        {
            "method": "GET",
            "route_or_trigger": "/api/status",
            "symbol_fqname": "server.api-router.<module>#L347",
            "file_path": "server/api-router.js",
            "line": 347,
        },
        {
            "method": "POST",
            "route_or_trigger": "/api/submit",
            "symbol_fqname": "server.api-router.<module>#L361",
            "file_path": "server/api-router.js",
            "line": 361,
        },
        {
            "method": "GET",
            "route_or_trigger": "/health",
            "symbol_fqname": "<block>:src/router.ts:12:18:GET:/health",
            "file_path": "src/router.ts",
            "line": 12,
        },
    ]
    res = _score_http_routes(key_routes, emitted_routes)
    assert (res["tp"], res["fp"], res["fn"]) == (3, 0, 0)


def test_enclosing_factory_same_file_within_8_lines_matches() -> None:
    key_routes = [
        {
            "method": "ANY",
            "path": "/api/auth/*",
            "handler_symbol": "createBetterAuthRouter",
            "file": "src/server.ts",
            "line": 42,
        }
    ]
    emitted_routes = [
        {
            "method": "ANY",
            "route_or_trigger": "/api/auth/*",
            "symbol_fqname": "<block>:src/server.ts:48:60:ANY:/api/auth/*",
            "file_path": "src/server.ts",
            "line": 48,
        }
    ]
    res = _score_http_routes(key_routes, emitted_routes)
    assert (res["tp"], res["fp"], res["fn"]) == (1, 0, 0)


def test_synthetic_handler_negative_line_distance_and_named_mismatch() -> None:
    # >1 line distance for anonymous@file:347 vs #L360 must fail.
    far_anon = _score_http_routes(
        [
            {
                "method": "GET",
                "path": "/api/status",
                "handler_symbol": "anonymous@api-router.js:347",
                "file": "server/api-router.js",
                "line": 347,
            }
        ],
        [
            {
                "method": "GET",
                "route_or_trigger": "/api/status",
                "symbol_fqname": "server.api-router.<module>#L360",
                "file_path": "server/api-router.js",
                "line": 360,
            }
        ],
    )
    assert (far_anon["tp"], far_anon["fp"], far_anon["fn"]) == (0, 1, 1)

    # Distinct named handlers must never match each other.
    named_mismatch = _score_http_routes(
        [
            {
                "method": "GET",
                "path": "/api/users",
                "handler_symbol": "getUsers",
                "file": "src/users.ts",
                "line": 10,
            }
        ],
        [
            {
                "method": "GET",
                "route_or_trigger": "/api/users",
                "symbol_fqname": "src.users.deleteUsers",
                "file_path": "src/users.ts",
                "line": 10,
            }
        ],
    )
    assert (named_mismatch["tp"], named_mismatch["fp"], named_mismatch["fn"]) == (0, 1, 1)

    # Enclosing factory >8 lines away or in another file must fail.
    far_factory = _score_http_routes(
        [
            {
                "method": "ANY",
                "path": "/api/auth/*",
                "handler_symbol": "createBetterAuthRouter",
                "file": "src/server.ts",
                "line": 42,
            }
        ],
        [
            {
                "method": "ANY",
                "route_or_trigger": "/api/auth/*",
                "symbol_fqname": "<block>:src/server.ts:60:70:ANY:/api/auth/*",
                "file_path": "src/server.ts",
                "line": 60,
            }
        ],
    )
    assert (far_factory["tp"], far_factory["fp"], far_factory["fn"]) == (0, 1, 1)


def test_one_way_store_canonical_aliases() -> None:
    graph = {
        "files": [
            {"path": "app/db.py", "module_id": "app.db"},
            {"path": "src/orm.js", "module_id": "src.orm"},
            {"path": "src/db.rs", "module_id": "src.db"},
        ],
        "nodes": [],
        "edges": [],
        "data_stores": [
            {"canonical": "gorm", "evidence": ["app/db.py:10"]},
            {"canonical": "redbean", "evidence": ["src/orm.js:5"]},
            {"canonical": "sea_orm", "evidence": ["src/db.rs:8"]},
        ],
    }
    key_pos = {
        "exhaustive": {"data_stores": True},
        "data_stores": [
            {"id": "DS-1", "canonical": "sql", "file": "app/db.py", "line": 10},
            {"id": "DS-2", "canonical": "redbean-node", "file": "src/orm.js", "line": 5},
            {"id": "DS-3", "canonical": "seaorm", "file": "src/db.rs", "line": 8},
        ],
    }
    res_pos = score_repo(key_pos, graph=graph, db_path=None)
    assert res_pos["scores"]["data_stores"]["tp"] == 3
    assert res_pos["scores"]["data_stores"]["recall"] == 1.0

    # One-way check: key expecting "sqlite" must reject emitted "gorm".
    key_neg = {
        "exhaustive": {"data_stores": True},
        "data_stores": [
            {"id": "DS-1", "canonical": "sqlite", "file": "app/db.py", "line": 10},
        ],
    }
    res_neg = score_repo(
        key_neg,
        graph={
            "files": [{"path": "app/db.py", "module_id": "app.db"}],
            "nodes": [],
            "edges": [],
            "data_stores": [{"canonical": "gorm", "evidence": ["app/db.py:10"]}],
        },
        db_path=None,
    )
    assert res_neg["scores"]["data_stores"]["tp"] == 0
    assert res_neg["scores"]["data_stores"]["fn"] == 1


def test_layered_server_request_lhs_emits_and_uncalled_string_helper_is_skipped(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "layered-lhs"}\n', encoding="utf-8")
    (repo / "src" / "router.ts").write_text(
        "export function dispatch(req: any, res: any) {\n"
        "  if (req.url === '/health') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "utils.ts").write_text(
        "export function helper() {\n"
        "  return 'v1';\n"
        "}\n"
        "export function parse(url: string) {\n"
        "  if (url === '/tr') {\n"
        "    return 'tr';\n"
        "  }\n"
        "  return url;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "server.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { dispatch } from "./router";\n'
        'import { helper } from "./utils";\n'
        "export function start() {\n"
        "  const v = helper();\n"
        "  return createServer((req, res) => {\n"
        "    if (v) return dispatch(req, res);\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/health" in eps
    assert "ep:ANY:/tr" not in eps


def test_qualified_method_call_does_not_collide_with_uncalled_import_sibling(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "receiver-collision"}\n', encoding="utf-8")
    (repo / "src" / "utils.ts").write_text(
        "export function helper() {\n"
        "  return 'v1';\n"
        "}\n"
        "export function parse(url: string) {\n"
        "  if (url === '/tr') {\n"
        "    return 'tr';\n"
        "  }\n"
        "  return url;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "server.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { helper } from "./utils";\n'
        "export function start() {\n"
        "  const v = helper();\n"
        "  return createServer((req, res) => {\n"
        "    const data = JSON.parse(String(req.url || '{}'));\n"
        "    if (req.url === '/ok' && v && data) {\n"
        "      return res.end('ok');\n"
        "    }\n"
        "  });\n"
        "}\n",
        encoding="utf-8",
    )
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/ok" in eps
    assert "ep:ANY:/tr" not in eps
