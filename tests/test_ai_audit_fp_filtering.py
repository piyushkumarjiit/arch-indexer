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
    assert set(cli_report["summary"]) == {"dead_fe_routes", "unwired_handlers", "total_dead_routes"}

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
