# SPDX-License-Identifier: FSL-1.1-ALv2
"""End-to-end smoke suite: index -> check-arch --ai-audit -> mcp stdio (P3-10)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_OK, main
from arch_indexer.mcp.server import MCP_PROTOCOL_VERSION, serve_stdio


def _build_polyglot_repo(tmp_path: Path) -> tuple[Path, Path]:
    """Create a synthetic TS + Python repo with live, dead, and unwired routes."""
    repo = tmp_path / "polyglot_repo"
    cache = tmp_path / "cache"
    (repo / "frontend").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)

    (repo / "frontend" / "client.ts").write_text(
        "\n".join(
            [
                "export async function loadOrders(): Promise<Response> {",
                '  return fetch("/api/orders");',
                "}",
                "",
                "export async function callGhost(): Promise<Response> {",
                '  return fetch("/api/ghost", { method: "POST" });',
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (repo / "backend" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "backend" / "service.py").write_text(
        "\n".join(
            [
                "def persist_order(order_id: str) -> str:",
                '    return f"saved:{order_id}"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "backend" / "app.py").write_text(
        "\n".join(
            [
                "from fastapi import FastAPI",
                "",
                "from backend.service import persist_order",
                "",
                "app = FastAPI()",
                "",
                "",
                '@app.get("/api/orders")',
                "def get_orders() -> str:",
                '    return persist_order("ord-1")',
                "",
                "",
                '@app.get("/api/orphan")',
                "def orphan_handler() -> str:",
                '    return "unused"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return repo, cache


def _run_mcp_session(
    repo: Path,
    cache: Path,
    requests: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    stdin = io.StringIO("\n".join(json.dumps(req) for req in requests) + "\n")
    stdout = io.StringIO()
    rc = serve_stdio(repo, cache_dir=cache, stdin=stdin, stdout=stdout)
    assert rc == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def test_polyglot_index_check_arch_ai_audit_and_mcp_e2e(tmp_path: Path, capsys) -> None:
    """Run index -> check-arch --ai-audit --format json -> mcp stdio end-to-end."""
    repo, cache = _build_polyglot_repo(tmp_path)

    # 1. Index the synthetic polyglot repository offline (produces index.db + docs/graph.json).
    rc_index = main(["index", str(repo), "--offline", "--cache-dir", str(cache)])
    capsys.readouterr()
    assert rc_index in (EXIT_OK, EXIT_DELTA_DETECTED)
    assert (repo / "docs" / "graph.json").is_file()

    # 2. Run check-arch --ai-audit --format json against the generated graph + index.db.
    rc_audit = main(
        [
            "check-arch",
            str(repo),
            "--ai-audit",
            "--advisory",
            "--format",
            "json",
            "--cache-dir",
            str(cache),
        ]
    )
    audit_out = capsys.readouterr().out
    assert rc_audit == EXIT_OK
    audit_payload = json.loads(audit_out)
    assert "ai_audit" in audit_payload
    ai_audit = audit_payload["ai_audit"]

    dead_fe_routes = {entry["route"] for entry in ai_audit["dead_fe_routes"]}
    unwired_routes = {entry["route"] for entry in ai_audit["unwired_handlers"]}
    assert "/api/ghost" in dead_fe_routes
    assert "/api/orders" not in dead_fe_routes
    assert "/api/orphan" in unwired_routes
    assert "/api/orders" not in unwired_routes

    # 3. Exercise stdio MCP server: initialize, tools/list, and tools/call.
    requests: list[dict[str, Any]] = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "reach", "arguments": {"target": "persist_order"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "flow_trace", "arguments": {"route_or_symbol": "/api/orders"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "architecture_violations", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "dead_routes", "arguments": {}},
        },
    ]
    responses = _run_mcp_session(repo, cache, requests)
    by_id = {resp["id"]: resp for resp in responses}
    assert set(by_id) == {1, 2, 3, 4, 5, 6}

    # initialize
    init_res = by_id[1]["result"]
    assert init_res["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert init_res["serverInfo"]["name"] == "arch-indexer"

    # tools/list
    tool_names = {tool["name"] for tool in by_id[2]["result"]["tools"]}
    assert {
        "def",
        "refs",
        "reach",
        "blast_radius",
        "flow_trace",
        "architecture_violations",
        "dead_routes",
    } <= tool_names

    # tools/call: reach
    reach_call = by_id[3]["result"]
    assert reach_call["isError"] is False
    reach_data = json.loads(reach_call["content"][0]["text"])
    assert reach_data["found"] is True
    assert any(n["fqname"].endswith("get_orders") for n in reach_data["nodes"])

    # tools/call: flow_trace
    flow_call = by_id[4]["result"]
    assert flow_call["isError"] is False
    flow_data = json.loads(flow_call["content"][0]["text"])
    assert flow_data["found"] is True
    assert flow_data["entrypoints"]
    assert any(s["fqname"].endswith("persist_order") for s in flow_data["services"])

    # tools/call: architecture_violations
    arch_call = by_id[5]["result"]
    assert arch_call["isError"] is False
    arch_data = json.loads(arch_call["content"][0]["text"])
    assert "rule_violations" in arch_data
    assert "cycles" in arch_data

    # tools/call: dead_routes
    dead_call = by_id[6]["result"]
    assert dead_call["isError"] is False
    dead_data = json.loads(dead_call["content"][0]["text"])
    mcp_dead_fe = {entry["route"] for entry in dead_data["dead_fe_routes"]}
    mcp_unwired = {entry["route"] for entry in dead_data["unwired_be_routes"]}
    assert "/api/ghost" in mcp_dead_fe
    assert "/api/orphan" in mcp_unwired
