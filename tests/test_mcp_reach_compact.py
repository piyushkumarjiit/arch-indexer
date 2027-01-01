# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-3: action-first reach schema, compact reach, and initialize.instructions."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import McpToolError, ReadOnlyMcpHandlers, serve_stdio


def _seed_reach_compact_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "svc").mkdir(parents=True)
    (repo / "src" / "api" / "routes.py").write_text("# routes\n", encoding="utf-8")
    (repo / "src" / "svc" / "orders.py").write_text("# orders\n", encoding="utf-8")

    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                {
                    "path": "src/api/routes.py",
                    "module": "mod:api",
                    "language": "python",
                    "sha256": "f1",
                    "line_count": 50,
                    "tier": "tree-sitter",
                },
                {
                    "path": "src/svc/orders.py",
                    "module": "mod:svc",
                    "language": "python",
                    "sha256": "f2",
                    "line_count": 30,
                    "tier": "tree-sitter",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.api.routes.create_order",
                    "name": "create_order",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 10,
                    "end_line": 18,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "app.api.routes.cli_sync",
                    "name": "cli_sync",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 22,
                    "end_line": 28,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s2",
                },
                {
                    "fqname": "app.svc.orders.save_order",
                    "name": "save_order",
                    "kind": "function",
                    "file_path": "src/svc/orders.py",
                    "start_line": 5,
                    "end_line": 15,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "app.svc.orders.orphan_fn",
                    "name": "orphan_fn",
                    "kind": "function",
                    "file_path": "src/svc/orders.py",
                    "start_line": 20,
                    "end_line": 24,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s4",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "create_order",
                    "method": "POST",
                    "route_or_trigger": "/api/orders",
                    "file_path": "src/api/routes.py",
                    "line": 10,
                    "symbol_fqname": "app.api.routes.create_order",
                    "auth_symbols_json": '["login_required"]',
                    "auth_status": "protected",
                    "auth_evidence": '["src/api/routes.py:9"]',
                    "confidence": "verified",
                    "rule_id": "django_url",
                },
                {
                    "kind": "cli",
                    "name": "cli_sync",
                    "method": "",
                    "route_or_trigger": "sync_orders",
                    "file_path": "src/api/routes.py",
                    "line": 22,
                    "symbol_fqname": "app.api.routes.cli_sync",
                    "auth_symbols_json": "[]",
                    "confidence": "verified",
                    "rule_id": "cli_cmd",
                },
            ]
        )
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "app.api.routes.create_order",
                    "callee_fqname": "app.svc.orders.save_order",
                    "file_path": "src/api/routes.py",
                    "line": 12,
                    "edge_kind": "direct",
                },
                {
                    "caller_fqname": "app.api.routes.cli_sync",
                    "callee_fqname": "app.svc.orders.save_order",
                    "file_path": "src/api/routes.py",
                    "line": 25,
                    "edge_kind": "direct",
                },
            ]
        )
    finally:
        store.close()
    return repo, cache_dir


def _run_stdio(repo: Path, cache_dir: Path, frames: list[dict[str, Any]]) -> list[dict[str, Any]]:
    stdin = io.StringIO("\n".join(json.dumps(f) for f in frames) + "\n")
    stdout = io.StringIO()
    rc = serve_stdio(repo, cache_dir=cache_dir, stdin=stdin, stdout=stdout)
    assert rc == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def test_reach_compact_renders_routes_chains_non_http_empty_and_stale(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_compact_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, default_format="compact")
    try:
        res = handlers.dispatch(
            "reach",
            {"target": "save_order", "direction": "backward", "format": "compact"},
        )
        assert res["found"] is True
        assert res["format"] == "compact"
        assert res["route_count"] == 1
        assert res["node_count"] == 3
        assert res["edge_count"] == 2
        assert res["estimated_tokens"] >= 1
        text = res["text"]
        assert "# reach save_order dir=backward depth=4 routes=1" in text
        assert "POST /api/orders | auth=protected(" in text
        assert "routes.create_order @ src/api/routes.py:10" in text
        assert "  -> orders.save_order" in text
        assert "# non_http:" in text
        assert "[cli] sync_orders | routes.cli_sync @ src/api/routes.py:22 | hops=1" in text

        # Zero HTTP routes case (symbol exists, no callers)
        empty_res = handlers.dispatch(
            "reach",
            {"target": "orphan_fn", "direction": "backward", "format": "compact"},
        )
        assert empty_res["found"] is True
        assert empty_res["route_count"] == 0
        assert (
            "(no reaching HTTP routes found in static call graph at max_depth=4)"
            in empty_res["text"]
        )

        # Unresolved symbol case
        miss_res = handlers.dispatch(
            "reach",
            {"target": "does_not_exist_xyz", "direction": "backward", "format": "compact"},
        )
        assert miss_res["found"] is False
        assert miss_res["route_count"] == 0
        assert (
            "(no reaching HTTP routes found in static call graph at max_depth=4)"
            in miss_res["text"]
        )

        # Staleness warning surfaces as ! stale:
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True
        )
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
        stale_store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
        try:
            stale_store.set_meta("created_at_commit", "0" * 40)
        finally:
            stale_store.close()
        stale_res = handlers.dispatch(
            "reach",
            {"target": "save_order", "direction": "backward", "format": "compact"},
        )
        assert "staleness_warning" in stale_res
        assert "! stale:" in stale_res["text"]
    finally:
        handlers.close()


def test_reach_default_stays_json_and_rejects_invalid_format(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_compact_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, default_format="compact")
    try:
        direct = handlers.dispatch("reach", {"target": "save_order", "direction": "backward"})
        assert "nodes" in direct and "edges" in direct and "text" not in direct

        with pytest.raises(McpToolError):
            handlers.dispatch(
                "reach",
                {"target": "save_order", "direction": "backward", "format": "xml"},
            )
    finally:
        handlers.close()

    responses = _run_stdio(
        repo,
        cache_dir,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "reach",
                    "arguments": {"target": "save_order", "direction": "backward"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "reach",
                    "arguments": {
                        "target": "save_order",
                        "direction": "backward",
                        "format": "compact",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "reach",
                    "arguments": {"target": "save_order", "format": "xml"},
                },
            },
        ],
    )
    # Default over stdio is still JSON
    parsed_default = json.loads(responses[0]["result"]["content"][0]["text"])
    assert parsed_default["found"] is True
    assert "nodes" in parsed_default

    # Opt-in format="compact" unwraps plain text over stdio
    compact_text = responses[1]["result"]["content"][0]["text"]
    assert compact_text.startswith("# reach save_order ")
    assert "POST /api/orders |" in compact_text

    # Invalid format returns -32602
    assert responses[2]["error"]["code"] == -32602


def test_tool_schemas_budget_and_reach_action_first(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_compact_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, default_format="compact")
    try:
        schemas = handlers.tool_schemas()
        serialized = json.dumps(schemas)
        assert len(serialized) < 6500, f"tools/list too large: {len(serialized)} chars"
        by_name = {s["name"]: s for s in schemas}
        reach_schema = by_name["reach"]
        desc = reach_schema["description"]
        assert desc.startswith("Find HTTP routes")
        for term in ("login_status", "login_proof", "static"):
            assert term in desc.lower()
        assert reach_schema["inputSchema"]["properties"]["format"]["default"] == "json"
        assert reach_schema["inputSchema"]["properties"]["max_depth"]["default"] == 4
    finally:
        handlers.close()


def test_initialize_returns_concise_instructions(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_compact_repo(tmp_path)
    responses = _run_stdio(
        repo,
        cache_dir,
        [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}],
    )
    instructions = responses[0]["result"].get("instructions")
    assert isinstance(instructions, str) and instructions.strip()
    assert len(instructions) <= 300
    assert "api_inventory" in instructions
    assert "reach" in instructions


def test_reach_compact_preserves_max_depth_zero(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_compact_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, default_format="compact")
    try:
        res = handlers.dispatch(
            "reach",
            {"target": "save_order", "direction": "backward", "max_depth": 0, "format": "compact"},
        )
        assert res["max_depth"] == 0
        assert res["route_count"] == 0
        assert "depth=0 " in res["text"]
        assert "(no reaching HTTP routes found in static call graph at max_depth=0)" in res["text"]
    finally:
        handlers.close()


def test_reach_compact_non_http_truncation_no_dangling_header_or_overcount() -> None:
    from arch_indexer.mcp.compact_format import render_compact_reach

    long_seg = "segment/" * 45  # ~360 chars per route
    payload = {
        "target": "save_order",
        "found": True,
        "direction": "backward",
        "max_depth": 4,
        "seeds": ["app.svc.orders.save_order"],
        "nodes": [
            {
                "fqname": "app.api.routes.create_order",
                "depth": 1,
                "entrypoints": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "route_or_trigger": f"/api/{long_seg}orders",
                        "file_line": "src/api/routes.py:10",
                        "login_status": "protected",
                    }
                ],
            },
            {
                "fqname": "app.api.routes.update_order",
                "depth": 1,
                "entrypoints": [
                    {
                        "kind": "http",
                        "method": "PUT",
                        "route_or_trigger": f"/api/{long_seg}orders/{{id}}",
                        "file_line": "src/api/routes.py:30",
                        "login_status": "protected",
                    }
                ],
            },
            {
                "fqname": "app.api.routes.cli_sync",
                "depth": 1,
                "entrypoints": [
                    {
                        "kind": "cli",
                        "method": "",
                        "route_or_trigger": "sync_orders_with_long_name",
                        "file_line": "src/api/routes.py:22",
                    }
                ],
            },
        ],
        "edges": [],
    }

    # Budget (min 800 chars) fits header + 1st HTTP route (~490 chars) only;
    # 1 HTTP route + 1 non-HTTP item = 2 omitted.
    rendered_before_non_http = render_compact_reach(payload, max_tokens=50)
    text_a = rendered_before_non_http["text"]
    assert "# non_http:" not in text_a
    assert "(2 items omitted to fit max_tokens=50)" in text_a

    # Choose a budget where both HTTP routes + "# non_http:" fit,
    # but adding the non_http row pushes over budget_chars - 64.
    full_text = render_compact_reach(payload, max_tokens=4000)["text"]
    before_non_http_row = full_text.split("# non_http:")[0] + "# non_http:"
    target_budget = len(before_non_http_row) + 64
    max_tokens_boundary = max(200, (target_budget + 3) // 4)
    assert len(full_text) + 64 > max_tokens_boundary * 4
    rendered_at_header = render_compact_reach(payload, max_tokens=max_tokens_boundary)
    text_b = rendered_at_header["text"]
    assert "# non_http:" not in text_b
    assert f"(1 items omitted to fit max_tokens={max_tokens_boundary})" in text_b


def test_reach_compact_chain_omits_redundant_handler_and_hops() -> None:
    from arch_indexer.mcp.compact_format import render_compact_reach

    # Multi-hop backward omits handler and hops= on the route line
    backward_payload = {
        "target": "save_order",
        "found": True,
        "direction": "backward",
        "max_depth": 4,
        "seeds": ["app.svc.orders.save_order"],
        "nodes": [
            {
                "fqname": "app.api.routes.create_order",
                "depth": 2,
                "entrypoints": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "route_or_trigger": "/api/orders",
                        "file_line": "src/api/routes.py:10",
                        "login_status": "protected",
                    }
                ],
            }
        ],
        "edges": [
            {"caller": "app.api.routes.create_order", "callee": "app.svc.orders.validate"},
            {"caller": "app.svc.orders.validate", "callee": "app.svc.orders.save_order"},
        ],
    }
    b_text = render_compact_reach(backward_payload)["text"]
    assert (
        "routes.create_order @ src/api/routes.py:10\n  -> orders.validate -> orders.save_order"
        in b_text
    )
    assert "hops=" not in b_text

    # Forward direction uses <- without repeating the handler
    forward_payload = {
        "target": "create_order",
        "found": True,
        "direction": "forward",
        "max_depth": 4,
        "seeds": ["app.api.routes.create_order"],
        "nodes": [
            {
                "fqname": "app.svc.orders.save_order",
                "depth": 1,
                "entrypoints": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "route_or_trigger": "/api/internal/save",
                        "file_line": "src/svc/orders.py:5",
                        "login_status": "public",
                    }
                ],
            }
        ],
        "edges": [
            {"caller": "app.api.routes.create_order", "callee": "app.svc.orders.save_order"},
        ],
    }
    f_text = render_compact_reach(forward_payload)["text"]
    assert "orders.save_order @ src/svc/orders.py:5\n  <- routes.create_order" in f_text
    assert "hops=" not in f_text

    # Direct (0-hop) entrypoint keeps hops=0 and emits no chain line
    direct_payload = {
        "target": "create_order",
        "found": True,
        "direction": "backward",
        "max_depth": 4,
        "seeds": ["app.api.routes.create_order"],
        "nodes": [
            {
                "fqname": "app.api.routes.create_order",
                "depth": 0,
                "entrypoints": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "route_or_trigger": "/api/orders",
                        "file_line": "src/api/routes.py:10",
                        "login_status": "protected",
                    }
                ],
            }
        ],
        "edges": [],
    }
    d_text = render_compact_reach(direct_payload)["text"]
    assert "routes.create_order @ src/api/routes.py:10 | hops=0" in d_text
    assert "  ->" not in d_text
    assert "  <-" not in d_text


def test_render_compact_reach_both_direction_picks_shorter_chain_with_cycle() -> None:
    from arch_indexer.mcp.compact_format import render_compact_reach

    cycle_payload = {
        "target": "save_order",
        "found": True,
        "direction": "both",
        "max_depth": 4,
        "seeds": ["app.svc.orders.save_order"],
        "nodes": [
            {
                "fqname": "app.api.routes.create_order",
                "depth": 1,
                "entrypoints": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "route_or_trigger": "/api/orders",
                        "file_line": "src/api/routes.py:10",
                        "login_status": "protected",
                    }
                ],
            }
        ],
        "edges": [
            {"caller": "app.svc.orders.save_order", "callee": "app.api.routes.create_order"},
            {"caller": "app.api.routes.create_order", "callee": "app.svc.a"},
            {"caller": "app.svc.a", "callee": "app.svc.b"},
            {"caller": "app.svc.b", "callee": "app.svc.orders.save_order"},
        ],
    }
    cycle_text = render_compact_reach(cycle_payload)["text"]
    assert "routes.create_order @ src/api/routes.py:10\n  <- orders.save_order" in cycle_text
    assert "  ->" not in cycle_text

    tie_payload = {
        **cycle_payload,
        "edges": [
            {"caller": "app.svc.orders.save_order", "callee": "app.api.routes.create_order"},
            {"caller": "app.api.routes.create_order", "callee": "app.svc.orders.save_order"},
        ],
    }
    tie_text = render_compact_reach(tie_payload)["text"]
    assert "routes.create_order @ src/api/routes.py:10\n  -> orders.save_order" in tie_text
    assert "  <-" not in tie_text
