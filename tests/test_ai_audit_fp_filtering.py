# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR 3: dead_fe_routes and unwired_handlers false-positive filtering."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.checks.ai_audit import classify_fe_route, run_ai_audit
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _fe(nid: str, method: str, route: str, fp: str, line: int) -> dict[str, object]:
    return {
        "id": nid,
        "kind": "frontend_caller",
        "file": fp,
        "line": line,
        "symbol": route,
        "metadata": {"method": method, "route": route},
    }


def _be(nid: str, method: str, route: str, fq: str, fp: str, line: int) -> dict[str, object]:
    return {
        "id": nid,
        "kind": "entrypoint",
        "file": fp,
        "line": line,
        "symbol": fq.rsplit(".", 1)[-1],
        "metadata": {"kind": "http", "method": method, "route": route, "symbol_fqname": fq},
    }


def test_classify_fe_route_four_classes() -> None:
    assert classify_fe_route("https://api.anthropic.com/v1/messages") == "external_origin"
    assert classify_fe_route("wss://stream.example.com/ws") == "external_origin"
    assert classify_fe_route("//cdn.example.com/v1/data") == "external_origin"
    assert classify_fe_route("${baseUrl}${path}") == "unresolved_template"
    assert classify_fe_route("${baseUrl}${AUTH_SESSION_PATH}") == "unresolved_template"
    assert classify_fe_route("/api/health") == "infra"
    assert classify_fe_route("/api/v1/readyz?full=1") == "infra"
    assert classify_fe_route("/actuator/health") == "infra"
    assert classify_fe_route("${API}/api/orders") == "app_route"
    assert classify_fe_route("/") == "app_route"


def test_fqd_outbound_fetches_and_generic_health_filtered(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "fqd", tmp_path / "cache"
    repo.mkdir()
    graph = {
        "files": [{"path": "scripts/linux-quota-reporter.mjs"}, {"path": "server/src/app.ts"}],
        "nodes": [
            _fe("fe:1", "POST", "https://api.anthropic.com/v1/oauth/token", "scripts/lqr.mjs", 715),
            _fe(
                "fe:2", "GET", "https://chatgpt.com/backend-api/wham/usage", "scripts/lqr.mjs", 807
            ),
            _fe("fe:3", "POST", "${host}/v1internal:loadCodeAssist", "scripts/lqr.mjs", 903),
            _fe("fe:4", "POST", "${host}/v1internal:fetchAvailableModels", "scripts/lqr.mjs", 926),
            _be("be:health", "ANY", "/api/health", "server.app.health", "server/src/app.ts", 50),
        ],
        "edges": [],
    }
    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert report["dead_fe_routes"] == []
    assert [r["route"] for r in report["unresolved_fe_routes"]] == [
        "${host}/v1internal:loadCodeAssist",
        "${host}/v1internal:fetchAvailableModels",
    ]
    assert report["unwired_handlers"] == []


def test_spa_leading_template_preserves_unwired_handlers(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "spa", tmp_path / "cache"
    repo.mkdir()
    graph = {
        "files": [{"path": "web/orders.ts"}, {"path": "api/routes.py"}],
        "nodes": [
            _fe("fe:1", "GET", "${API}/api/orders", "web/orders.ts", 10),
            _be("be:1", "POST", "/api/unwired", "api.routes.unwired", "api/routes.py", 20),
        ],
        "edges": [],
    }
    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert report["dead_fe_routes"] == []
    assert [r["route"] for r in report["unresolved_fe_routes"]] == ["${API}/api/orders"]
    assert [r["route"] for r in report["unwired_handlers"]] == ["/api/unwired"]


def test_acp_templates_infra_wildcard_rescue_cap_and_tps(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "acp", tmp_path / "cache"
    repo.mkdir()
    graph = {
        "files": [{"path": "fe/api.ts"}, {"path": "be/ctrl.java"}],
        "nodes": [
            _fe("fe:t1", "GET", "${baseUrl}${path}", "fe/http.ts", 263),
            _fe("fe:t2", "GET", "${baseUrl}${AUTH_SESSION_PATH}", "fe/http.ts", 440),
            _fe("fe:inf", "ANY", "/actuator/health", "fe/platformApi.ts", 220),
            _fe(
                "fe:w3", "ANY", "/api/v1/solutions/lsqm/sources/{source}", "fe/platformApi.ts", 300
            ),
            _fe(
                "fe:w6",
                "ANY",
                "/api/v1/solutions/lsqm/documents/{param}/{action}",
                "fe/platformApi.ts",
                522,
            ),
            _fe(
                "fe:tp1",
                "PUT",
                "/api/v1/solutions/lsqm/auto-metadata/batches/{param}/items/{param}/review",
                "fe/autoMetadataApi.ts",
                224,
            ),
            _fe(
                "fe:tp2",
                "POST",
                "/api/v1/solutions/lsqm/auto-metadata/corpus/index",
                "fe/autoMetadataApi.ts",
                279,
            ),
            _fe(
                "fe:tp3",
                "ANY",
                "/api/v1/solutions/lsqm/auto-metadata/corpus/status",
                "fe/autoMetadataApi.ts",
                289,
            ),
            _be("be:s1", "GET", "/api/v1/solutions/lsqm/sources/a", "be.C.s1", "be/C.java", 1),
            _be("be:s2", "GET", "/api/v1/solutions/lsqm/sources/b", "be.C.s2", "be/C.java", 2),
            _be("be:s3", "GET", "/api/v1/solutions/lsqm/sources/c", "be.C.s3", "be/C.java", 3),
            *[
                _be(
                    f"be:d{i}",
                    "GET",
                    f"/api/v1/solutions/lsqm/documents/{{objectId}}/act{i}",
                    f"be.C.d{i}",
                    "be/C.java",
                    10 + i,
                )
                for i in range(6)
            ],
            _be(
                "be:tp1",
                "PATCH",
                "/api/v1/solutions/lsqm/auto-metadata/batches/{batchId}/items/{itemId}",
                "be.Auto.review",
                "be/Auto.java",
                294,
            ),
        ],
        "edges": [],
    }
    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert [r["line"] for r in report["dead_fe_routes"]] == [224, 279, 289]
    assert [r["line"] for r in report["unresolved_fe_routes"]] == [263, 440]
    unwired_ids = {r["id"] for r in report["unwired_handlers"]}
    assert not ({"be:s1", "be:s2", "be:s3"} & unwired_ids)
    assert {"be:d0", "be:d1", "be:d2", "be:d3", "be:d4", "be:d5"} <= unwired_ids
    assert any("documents/{param}/{action}" in msg for msg in report["limitations"])


def test_backend_only_repo_skips_unwired_on_cli_and_mcp(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "rag", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                {
                    "path": "fastapi_rag_service.py",
                    "language": "python",
                    "module": "rag",
                    "tier": "tree_sitter",
                    "line_count": 100,
                    "sha256": "abc",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "method": "POST",
                    "route_or_trigger": "/ask",
                    "symbol_fqname": "rag.ask",
                    "file_path": "fastapi_rag_service.py",
                    "line": 499,
                    "name": "ask",
                }
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    graph = {
        "nodes": [_be("ep:POST:/ask", "POST", "/ask", "rag.ask", "fastapi_rag_service.py", 499)],
        "edges": [],
    }
    cli_report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert cli_report["unwired_handlers"] == []
    assert cli_report["limitations"] == ["0 in-repo frontend callers; unwired_handlers skipped"]
    assert set(cli_report["summary"]) == {
        "dead_fe_routes",
        "unwired_handlers",
        "total_dead_routes",
        "unprotected_mutating_routes",
        "potential_secrets",
    }

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        mcp_report = handlers.dispatch("dead_routes", {})
    finally:
        handlers.close()
    assert mcp_report["unwired_be_routes"] == []
    assert mcp_report["limitations"] == ["0 in-repo frontend callers; unwired_handlers skipped"]
    assert set(mcp_report["summary"]) == {
        "dead_fe_routes",
        "unwired_be_routes",
        "total_dead_routes",
    }


def test_db_fallback_enforces_wildcard_cap_and_literal_guard(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "dbfb", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                {
                    "path": "fe/api.ts",
                    "language": "typescript",
                    "module": "fe",
                    "tier": "tree_sitter",
                    "line_count": 50,
                    "sha256": "fe1",
                },
                {
                    "path": "be/C.java",
                    "language": "java",
                    "module": "be",
                    "tier": "tree_sitter",
                    "line_count": 50,
                    "sha256": "be1",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "method": "ANY",
                    "route_or_trigger": "/api/v1/solutions/lsqm/documents/{param}/{action}",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 10,
                    "name": "docs",
                },
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/api/{param}",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 20,
                    "name": "one_lit",
                },
                {
                    "kind": "api_call",
                    "method": "ANY",
                    "route_or_trigger": "/api/v1/solutions/lsqm/sources/{source}",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 30,
                    "name": "sources",
                },
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 40,
                    "name": "orders",
                },
                *[
                    {
                        "kind": "http",
                        "method": "GET",
                        "route_or_trigger": f"/api/v1/solutions/lsqm/documents/{{objectId}}/act{i}",
                        "symbol_fqname": f"be.C.d{i}",
                        "file_path": "be/C.java",
                        "line": 10 + i,
                        "name": f"d{i}",
                    }
                    for i in range(6)
                ],
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/api/users",
                    "symbol_fqname": "be.C.users",
                    "file_path": "be/C.java",
                    "line": 30,
                    "name": "users",
                },
                *[
                    {
                        "kind": "http",
                        "method": "GET",
                        "route_or_trigger": f"/api/v1/solutions/lsqm/sources/s{i}",
                        "symbol_fqname": f"be.C.s{i}",
                        "file_path": "be/C.java",
                        "line": 40 + i,
                        "name": f"s{i}",
                    }
                    for i in range(3)
                ],
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "be.C.orders",
                    "file_path": "be/C.java",
                    "line": 50,
                    "name": "orders",
                },
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    empty_graph: dict[str, object] = {"nodes": [], "edges": []}
    cli_report = run_ai_audit(empty_graph, repo, cache_dir=cache_dir)
    assert [r["route"] for r in cli_report["dead_fe_routes"]] == ["/api/{param}"]
    assert any("documents/{param}/{action}" in msg for msg in cli_report["limitations"])
    cli_unwired = {r["route"] for r in cli_report["unwired_handlers"]}
    assert "/api/users" in cli_unwired
    doc_actions = {f"/api/v1/solutions/lsqm/documents/{{objectId}}/act{i}" for i in range(6)}
    assert doc_actions <= cli_unwired
    assert "/api/orders" not in cli_unwired
    assert not ({f"/api/v1/solutions/lsqm/sources/s{i}" for i in range(3)} & cli_unwired)

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        mcp_report = handlers.dispatch("dead_routes", {})
    finally:
        handlers.close()
    assert [r["route"] for r in mcp_report["dead_fe_routes"]] == ["/api/{param}"]
    assert any("documents/{param}/{action}" in msg for msg in mcp_report["limitations"])
    mcp_unwired = {r["route"] for r in mcp_report["unwired_be_routes"]}
    assert mcp_unwired == cli_unwired


def test_db_fallback_exact_parameterized_routes_match_without_wildcard_rescue(
    tmp_path: Path,
) -> None:
    repo, cache_dir = tmp_path / "dbexact", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                {
                    "path": "fe/api.ts",
                    "language": "typescript",
                    "module": "fe",
                    "tier": "tree_sitter",
                    "line_count": 50,
                    "sha256": "fe1",
                },
                {
                    "path": "be/C.java",
                    "language": "java",
                    "module": "be",
                    "tier": "tree_sitter",
                    "line_count": 50,
                    "sha256": "be1",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/users/{id}",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 10,
                    "name": "user_by_id",
                },
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/api/v1/users/{id}",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 20,
                    "name": "v1_user_by_id",
                },
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/api/v1/{service}/health",
                    "symbol_fqname": "",
                    "file_path": "fe/api.ts",
                    "line": 30,
                    "name": "svc_health",
                },
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/users/{id}",
                    "symbol_fqname": "be.C.userById",
                    "file_path": "be/C.java",
                    "line": 10,
                    "name": "userById",
                },
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/users/profile",
                    "symbol_fqname": "be.C.profile",
                    "file_path": "be/C.java",
                    "line": 15,
                    "name": "profile",
                },
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/api/v1/users/{id}",
                    "symbol_fqname": "be.C.v1UserById",
                    "file_path": "be/C.java",
                    "line": 20,
                    "name": "v1UserById",
                },
                *[
                    {
                        "kind": "http",
                        "method": "GET",
                        "route_or_trigger": f"/api/v1/users/act{i}",
                        "symbol_fqname": f"be.C.act{i}",
                        "file_path": "be/C.java",
                        "line": 30 + i,
                        "name": f"act{i}",
                    }
                    for i in range(6)
                ],
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/api/v1/{service}/health",
                    "symbol_fqname": "be.C.svcHealth",
                    "file_path": "be/C.java",
                    "line": 50,
                    "name": "svcHealth",
                },
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    empty_graph: dict[str, object] = {"nodes": [], "edges": []}
    cli_report = run_ai_audit(empty_graph, repo, cache_dir=cache_dir, include_infra=True)
    assert cli_report["dead_fe_routes"] == []
    cli_unwired = {r["route"] for r in cli_report["unwired_handlers"]}
    assert "/users/{id}" not in cli_unwired
    assert "/api/v1/users/{id}" not in cli_unwired
    assert "/api/v1/{service}/health" not in cli_unwired
    assert "/users/profile" in cli_unwired
    assert {f"/api/v1/users/act{i}" for i in range(6)} <= cli_unwired

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        mcp_report = handlers.dispatch("dead_routes", {"include_infra": True})
    finally:
        handlers.close()
    assert mcp_report["dead_fe_routes"] == []
    assert {r["route"] for r in mcp_report["unwired_be_routes"]} == cli_unwired
