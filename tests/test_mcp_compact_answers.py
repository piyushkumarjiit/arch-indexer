# SPDX-License-Identifier: FSL-1.1-ALv2
"""Unit tests for Step 5a PR-1 compact, token-budgeted MCP answers and Option C framing."""

from __future__ import annotations

import io
import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.arch_map import estimate_tokens
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import McpToolError, ReadOnlyMcpHandlers, serve_stdio
from arch_indexer.mcp.query_handlers import API_INVENTORY_SCHEMA

_HTTP_ROW_RE = re.compile(
    r"^[A-Z,]+ /\S* \| auth=(?:protected|public|optional|not_determined)\([^)]+\) \| "
    r"\S+ @ \S+:\d+(?: \| .+)?$"
)
_NON_HTTP_ROW_RE = re.compile(r"^\[[a-z_]+\] .+ \| \S+ @ \S+:\d+(?: \| .+)?$")
_FOOTER_RE = re.compile(
    r"^\.\.\. truncated: (?:showing \d+\.\.\d+ of \d+ \(\d+ omitted\); re-call with offset=\d+ "
    r"or filter by \S+|0 rows fit within max_tokens=\d+; increase max_tokens or filter)$"
)


def _seed_compact_repo(
    tmp_path: Path,
    *,
    route_count: int = 12,
    include_extras: bool = False,
    include_warnings: bool = False,
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    cache_dir = tmp_path / "cache"
    docs_dir = repo / "docs"
    docs_dir.mkdir()
    (repo / "app.py").write_text("def handler():\n    return None\n", encoding="utf-8")

    with IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db") as store:
        store.set_meta("created_at_commit", "deadbeef12345678")
        store.set_meta("include_tests", "0")
        store.insert_files(
            [
                {
                    "path": "app.py",
                    "language": "python",
                    "module": "app",
                    "tier": "tree-sitter",
                    "line_count": 100,
                    "sha256": "h1",
                },
                {
                    "path": "openapi.yaml",
                    "language": "yaml",
                    "module": "api",
                    "tier": "scip",
                    "line_count": 20,
                    "sha256": "h2",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.api.views.OrderViewSet.create_order",
                    "name": "create_order",
                    "kind": "function",
                    "file_path": "app.py",
                    "start_line": 1,
                    "end_line": 2,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s1",
                }
            ]
        )

        ep_rows: list[tuple[Any, ...]] = []
        for idx in range(route_count):
            method = "POST" if idx % 2 == 0 else "GET"
            status = ("protected", "public", "optional", "not_determined")[idx % 4]
            guards = json.dumps(["g1", "g2", "g3"]) if status == "protected" else "[]"
            reason = "unresolved_guard" if status == "not_determined" else None
            evidence = (
                json.dumps(["app.py:1"])
                if status == "protected" and idx == 0
                else (json.dumps([""]) if status == "protected" else None)
            )
            ep_rows.append(
                (
                    "http",
                    f"ep_{idx}",
                    method,
                    f"/api/v1/items/{idx}/action",
                    "app.py",
                    10 + idx,
                    "app.api.views.OrderViewSet.create_order",
                    guards,
                    "high",
                    "builtin:python.fastapi",
                    status,
                    reason,
                    evidence,
                )
            )

        if include_extras:
            ep_rows.extend(
                [
                    (
                        "http",
                        "partial_ep",
                        "DELETE",
                        "/api/v2/orders/{id}",
                        "app.py",
                        90,
                        None,
                        "[]",
                        "partial",
                        "builtin:route_source:openapi",
                        "public",
                        "no_guard_decorator_found",
                        None,
                    ),
                    (
                        "http",
                        "conflict_code",
                        "GET",
                        "/api/v2/orders/{id}",
                        "app.py",
                        91,
                        "app.api.views.OrderViewSet.create_order",
                        json.dumps(["require_login"]),
                        "high",
                        "builtin:python.django",
                        "protected",
                        None,
                        json.dumps(["app.py:2"]),
                    ),
                    (
                        "http",
                        "conflict_openapi",
                        "GET",
                        "/api/v2/orders/<id>/",
                        "openapi.yaml",
                        12,
                        None,
                        "[]",
                        "high",
                        "builtin:route_source:openapi",
                        "public",
                        "no_guard_found",
                        None,
                    ),
                    (
                        "job",
                        "nightly",
                        "",
                        "nightly_sync",
                        "app.py",
                        95,
                        "app.api.views.OrderViewSet.create_order",
                        "[]",
                        "high",
                        "repo:jobs.custom",
                        None,
                        None,
                        None,
                    ),
                ]
            )

        store.conn.executemany(
            "INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line, "
            "symbol_fqname, auth_symbols_json, confidence, rule_id, auth_status, "
            "auth_status_reason, auth_evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ep_rows,
        )
        if include_extras:
            store.conn.execute(
                "INSERT INTO dataflow_edges(id, tool, tool_version, rule_id, entry_id, "
                "source_fqname, source_file, source_line, sink_fqname, sink_file, sink_line, "
                "sink_boundary_id, path_json) VALUES ('df1', 'semgrep', '1', 'r1', "
                "'ep:DELETE:/api/v2/orders/{id}', 'req.body', 'app.py', 90, "
                "'db.exec', 'app.py', 90, 'ds:postgres', '[]')"
            )
        if include_warnings:
            store.set_meta(
                "unread_files_json",
                json.dumps(
                    [
                        {"file": "broken_a.py", "reason": "syntax_errors"},
                        {"file": "broken_b.py", "reason": "syntax_errors"},
                        {"file": "broken_c.py", "reason": "syntax_errors"},
                        {"file": "broken_d.py", "reason": "syntax_errors"},
                    ]
                ),
            )
        store.conn.commit()

    graph_payload: dict[str, Any] = {"nodes": [], "edges": []}
    if include_extras:
        graph_payload["nodes"] = [
            {"id": "ds:postgres", "kind": "datastore"},
            {"id": "ext:stripe", "kind": "external"},
        ]
        graph_payload["edges"] = [
            {
                "source": "ep:POST:/api/v1/items/0/action",
                "target": "ds:postgres",
                "kind": "writes",
            },
            {
                "source": "ep:POST:/api/v1/items/0/action",
                "target": "ext:stripe",
                "kind": "calls",
            },
        ]
    if include_warnings:
        graph_payload["coverage_diagnostics"] = [
            {"unit_id": f"py:u{i}", "reason": "low_route_coverage", "framework": "django"}
            for i in range(4)
        ]
    (docs_dir / "graph.json").write_text(json.dumps(graph_payload), encoding="utf-8")
    return repo, cache_dir


def _body_lines(text: str) -> list[str]:
    return [
        line
        for line in text.splitlines()
        if line
        and not line.startswith("#")
        and not line.startswith("!")
        and not line.startswith("...")
    ]


@pytest.mark.parametrize("max_tokens", [200, 500, 2000, 12000])
def test_compact_row_grammar_and_token_budget(tmp_path: Path, max_tokens: int) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=60, include_extras=True)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact", "max_tokens": max_tokens})
    finally:
        handlers.close()

    text = res["text"]
    assert res["format"] == "compact"
    assert res["estimated_tokens"] == estimate_tokens(text)
    assert estimate_tokens(text) <= max_tokens

    body = _body_lines(text)
    assert res["returned"] == len(body)
    assert res["omitted"] == res["total"] - res["offset"] - res["returned"]
    for line in body:
        assert _HTTP_ROW_RE.match(line) or _NON_HTTP_ROW_RE.match(line), f"bad row: {line}"

    last_line = text.splitlines()[-1]
    if res["truncated"]:
        assert _FOOTER_RE.match(last_line), f"missing/cut footer: {last_line}"
    else:
        assert not last_line.startswith("... truncated:")


def test_compact_pagination_completeness_and_past_end(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=25)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        collected: list[str] = []
        offset = 0
        total = None
        while True:
            res = handlers.dispatch(
                "api_inventory", {"format": "compact", "max_tokens": 250, "offset": offset}
            )
            total = res["total"]
            rows = _body_lines(res["text"])
            assert len(rows) == res["returned"] > 0
            collected.extend(rows)
            if not res["truncated"]:
                break
            offset += res["returned"]

        assert len(collected) == total == len(set(collected))
        past_end = handlers.dispatch("api_inventory", {"format": "compact", "offset": total + 5})
        assert past_end["found"] is True
        assert past_end["returned"] == 0
        assert past_end["omitted"] == 0
        assert past_end["truncated"] is False
        assert f"(offset={total + 5} >= total={total})" in past_end["text"]
    finally:
        handlers.close()


def test_compact_auth_provenance_and_conflict_honesty(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=4, include_extras=True)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact"})
        # Also verify conflict detection works across pagination boundaries.
        paged = handlers.dispatch("api_inventory", {"format": "compact", "offset": 2, "limit": 2})
    finally:
        handlers.close()

    text = res["text"]
    assert res["conflicts_count"] == 1
    assert "conflicts=1" in text.splitlines()[0]
    assert "tiers=scip:1,tree-sitter:1" in text.splitlines()[1]
    assert "auth=protected(g1,g2,+1; app.py:1)" in text
    protected_lines = [line for line in _body_lines(text) if "auth=protected(" in line]
    assert all("line_not_recorded" not in line for line in protected_lines)
    assert "auth=public(no_guard_found)" in text
    assert "auth=optional(line_not_recorded)" in text
    assert "auth=not_determined(unresolved_guard)" in text
    assert "review_login" in text
    assert "UNPROTECTED_MUTATING" in text
    assert "[partial]" in text
    assert "ds=ds:postgres" in text
    assert "ext=ext:stripe" in text
    assert "taint=1" in text
    assert "rule:route_source:openapi" in text
    assert "human:jobs.custom" in text

    conflict_rows = [line for line in _body_lines(text) if "auth_conflict" in line]
    assert len(conflict_rows) == 2
    assert any("OrderViewSet.create_order @ app.py:91" in r for r in conflict_rows)
    assert any("- @ openapi.yaml:12" in r for r in conflict_rows)

    job_rows = [line for line in _body_lines(text) if line.startswith("[job] ")]
    assert len(job_rows) == 1
    assert "auth=" not in job_rows[0]
    assert paged["conflicts_count"] == 1


def test_compact_warnings_present_and_trimmed_at_tight_budget(tmp_path: Path) -> None:
    repo_warn, cache_warn = _seed_compact_repo(tmp_path / "w", route_count=4, include_warnings=True)
    repo_clean, cache_clean = _seed_compact_repo(
        tmp_path / "c", route_count=4, include_warnings=False
    )
    h_warn = ReadOnlyMcpHandlers(repo_warn, cache_dir=cache_warn)
    h_clean = ReadOnlyMcpHandlers(repo_clean, cache_dir=cache_clean)
    try:
        warn_res = h_warn.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
        tight_res = h_warn.dispatch("api_inventory", {"format": "compact", "max_tokens": 200})
        clean_res = h_clean.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
    finally:
        h_warn.close()
        h_clean.close()

    assert warn_res["coverage_warnings_count"] == 4
    assert warn_res["unread_files_count"] == 4
    assert "! coverage_warnings=4:" in warn_res["text"]
    assert "(+1 more)" in warn_res["text"]
    assert "! unread_files=4:" in warn_res["text"]
    assert estimate_tokens(tight_res["text"]) <= 200
    assert "! coverage_warnings=4" in tight_res["text"]
    assert "! unread_files=4" in tight_res["text"]
    assert "! coverage_warnings=" not in clean_res["text"]
    assert "! unread_files=" not in clean_res["text"]


def test_filters_limits_and_validation_errors(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=8, include_extras=True)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        by_prefix = handlers.dispatch(
            "api_inventory", {"format": "compact", "path_prefix": "/api/v2/"}
        )
        assert by_prefix["total"] == 3

        by_auth = handlers.dispatch(
            "api_inventory", {"format": "compact", "auth_status": "protected,optional"}
        )
        assert by_auth["total"] == 5

        large_limit = handlers.dispatch("api_inventory", {"format": "compact", "limit": 1000})
        assert large_limit["total"] == 12

        with pytest.raises(McpToolError, match="limit"):
            handlers.dispatch("api_inventory", {"limit": 2001})
        with pytest.raises(McpToolError, match="format"):
            handlers.dispatch("api_inventory", {"format": "xml"})
        with pytest.raises(McpToolError, match="auth_status"):
            handlers.dispatch("api_inventory", {"auth_status": "bogus"})
        for bad_auth in ("", [], 123):
            with pytest.raises(McpToolError, match="auth_status") as exc_info:
                handlers.dispatch("api_inventory", {"auth_status": bad_auth})
            assert "kind" not in str(exc_info.value)
    finally:
        handlers.close()


def test_compact_early_returns_respect_token_budget_with_long_warnings(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=4, include_warnings=True)
    with IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db") as store:
        store.set_meta(
            "unread_files_json",
            json.dumps(
                [
                    {
                        "file": f"very/long/nested/package/path/with/extra/depth/module_{i}.py",
                        "reason": "syntax_errors",
                    }
                    for i in range(4)
                ]
            ),
        )
        store.conn.commit()
    graph_path = repo / "docs" / "graph.json"
    graph_data = json.loads(graph_path.read_text(encoding="utf-8"))
    graph_data["coverage_diagnostics"] = [
        {
            "unit_id": f"python:very/long/nested/unit/path/with/extra/depth/service_{i}",
            "reason": "low_route_coverage_across_multiple_controllers",
            "framework": "django",
        }
        for i in range(4)
    ]
    graph_path.write_text(json.dumps(graph_data), encoding="utf-8")

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        past_end = handlers.dispatch(
            "api_inventory", {"format": "compact", "max_tokens": 200, "offset": 99}
        )
        empty_match = handlers.dispatch(
            "api_inventory",
            {"format": "compact", "max_tokens": 200, "path_prefix": "/no-such-prefix/"},
        )
    finally:
        handlers.close()

    for res in (past_end, empty_match):
        assert estimate_tokens(res["text"]) <= 200
        assert "! coverage_warnings=4" in res["text"]
        assert "! unread_files=4" in res["text"]
        assert "(+1 more)" not in res["text"]


def test_compact_omitted_limit_caps_at_2000_rows(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=0)
    with IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db") as store:
        store.conn.executemany(
            "INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line, "
            "symbol_fqname, auth_symbols_json, confidence, rule_id, auth_status, "
            "auth_status_reason, auth_evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("job", f"j{i}", "", f"j{i}", "a.py", 1, None, "[]", "high", None, None, None, None)
                for i in range(2005)
            ],
        )
        store.conn.commit()
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact", "max_tokens": 16000})
    finally:
        handlers.close()

    assert res["total"] == 2005
    assert res["returned"] == 2000
    assert res["omitted"] == 5
    assert res["truncated"] is True


def test_option_c_transport_defaults_and_stdio_multiline_framing(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=4)

    py_handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        schemas = {s["name"]: s for s in py_handlers.tool_schemas()}
        assert schemas["api_inventory"]["inputSchema"]["properties"]["format"]["default"] == "json"
        assert API_INVENTORY_SCHEMA["inputSchema"]["properties"]["format"]["default"] == "json"
        py_res = py_handlers.dispatch("api_inventory", {})
        assert "items" in py_res
    finally:
        py_handlers.close()

    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "api_inventory", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "api_inventory", "arguments": {"format": "json"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "api_inventory", "arguments": {"format": "invalid"}},
        },
    ]
    stdin = io.StringIO("".join(json.dumps(f) + "\n" for f in frames))
    stdout = io.StringIO()
    assert serve_stdio(repo, cache_dir=cache_dir, stdin=stdin, stdout=stdout) == 0
    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]

    stdio_schemas = {s["name"]: s for s in responses[0]["result"]["tools"]}
    assert (
        stdio_schemas["api_inventory"]["inputSchema"]["properties"]["format"]["default"]
        == "compact"
    )

    inv_text = responses[1]["result"]["content"][0]["text"]
    assert inv_text.startswith("# api_inventory ")
    assert "\n" in inv_text
    with pytest.raises(json.JSONDecodeError):
        json.loads(inv_text)

    inv_json = json.loads(responses[2]["result"]["content"][0]["text"])
    assert "items" in inv_json
    assert responses[3]["error"]["code"] == -32602


def test_compact_determinism_and_warm_latency(tmp_path: Path) -> None:
    repo, cache_dir = _seed_compact_repo(tmp_path, route_count=20, include_extras=True)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        first = handlers.dispatch("api_inventory", {"format": "compact"})["text"]
        t0 = time.perf_counter()
        second = handlers.dispatch("api_inventory", {"format": "compact"})["text"]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        handlers.close()

    assert first == second
    assert elapsed_ms < 50.0
