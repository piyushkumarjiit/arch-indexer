# SPDX-License-Identifier: FSL-1.1-ALv2
"""Unit tests for Step 5a PR-1b compact, token-budgeted entrypoints and Option C framing."""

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
from arch_indexer.mcp.query_handlers import ENTRYPOINTS_SCHEMA

_HEADER1_RE = re.compile(
    r"^# entrypoints total=\d+ returned=\d+ offset=\d+ "
    r"http=\d+ \(protected=\d+ public=\d+ optional=\d+ not_determined=\d+\) "
    r"other=\d+(?: conflicts=\d+)?$"
)
_HTTP_ROW_RE = re.compile(
    r"^[A-Z,]+ /\S* \| auth=(?:protected|public|optional|not_determined)\([^)]+\) \| "
    r"\S+ @ \S+:\d+(?: \| .+)?$"
)
_NON_HTTP_ROW_RE = re.compile(r"^\[[a-z_]+\] .+ \| \S+ @ \S+:\d+(?: \| .+)?$")
_FOOTER_RE = re.compile(
    r"^\.\.\. truncated: (?:showing \d+\.\.\d+ of \d+ \(\d+ omitted\); re-call with offset=\d+ "
    r"or filter by \S+|0 rows fit within max_tokens=\d+; increase max_tokens or filter)$"
)


def _seed_entrypoints_repo(
    tmp_path: Path,
    *,
    http_count: int = 12,
    job_count: int = 2,
    include_conflict: bool = False,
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
        if include_warnings:
            store.set_meta(
                "unread_files_json",
                json.dumps([{"file": "broken.py", "reason": "syntax_errors"}]),
            )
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
                    "path": "worker.py",
                    "language": "python",
                    "module": "worker",
                    "tier": "scip",
                    "line_count": 40,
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
        for idx in range(http_count):
            method = "POST" if idx % 2 == 0 else "GET"
            status = ("protected", "public", "optional", "not_determined")[idx % 4]
            guards = json.dumps(["g1", "g2", "g3"]) if status == "protected" else "[]"
            reason = "unresolved_guard" if status == "not_determined" else None
            evidence = json.dumps(["app.py:1"]) if status == "protected" and idx == 0 else None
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
        for jidx in range(job_count):
            ep_rows.append(
                (
                    "job",
                    f"sync_job_{jidx}",
                    "",
                    f"sync_job_{jidx}",
                    "worker.py",
                    5 + jidx,
                    "worker.tasks.sync_orders",
                    "[]",
                    "high",
                    "builtin:python.celery",
                    None,
                    None,
                    None,
                )
            )
        if include_conflict:
            ep_rows.extend(
                [
                    (
                        "http",
                        "dup_code",
                        "GET",
                        "/api/v1/orders/{id}",
                        "app.py",
                        90,
                        "app.api.views.OrderViewSet.retrieve",
                        json.dumps(["require_auth"]),
                        "high",
                        "builtin:python.drf",
                        "protected",
                        None,
                        json.dumps(["app.py:90"]),
                    ),
                    (
                        "http",
                        "dup_spec",
                        "GET",
                        "/api/v1/orders/{order_id}",
                        "app.py",
                        91,
                        None,
                        "[]",
                        "high",
                        "openapi",
                        "public",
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
        store.conn.commit()

    if include_warnings:
        (docs_dir / "graph.json").write_text(
            json.dumps(
                {
                    "coverage_diagnostics": [
                        {
                            "unit_id": "py:app",
                            "reason": "low_route_coverage",
                            "framework": "django",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
    return repo, cache_dir


@pytest.mark.parametrize("max_tokens", [200, 500, 2000, 12000])
def test_entrypoints_compact_budget_and_row_grammar(tmp_path: Path, max_tokens: int) -> None:
    repo, cache_dir = _seed_entrypoints_repo(tmp_path, http_count=24, job_count=4)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("entrypoints", {"format": "compact", "max_tokens": max_tokens})
    finally:
        handlers.close()

    assert res["format"] == "compact"
    assert estimate_tokens(res["text"]) <= max_tokens
    assert res["omitted"] == res["total"] - res["returned"]

    lines = res["text"].splitlines()
    assert _HEADER1_RE.match(lines[0]), lines[0]
    assert lines[1].startswith("# proof: default_login_rule=")

    body_lines = [
        ln for ln in lines[2:] if not ln.startswith("! ") and not ln.startswith("... truncated:")
    ]
    assert len(body_lines) == res["returned"]
    for row in body_lines:
        assert _HTTP_ROW_RE.match(row) or _NON_HTTP_ROW_RE.match(row), row

    footer_lines = [ln for ln in lines if ln.startswith("... truncated:")]
    if res["truncated"]:
        assert len(footer_lines) == 1
        assert _FOOTER_RE.match(footer_lines[0]), footer_lines[0]
    else:
        assert footer_lines == []


def test_entrypoints_compact_pagination_completeness_and_past_end(tmp_path: Path) -> None:
    repo, cache_dir = _seed_entrypoints_repo(tmp_path, http_count=16, job_count=2)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        seen_rows: list[str] = []
        offset = 0
        while True:
            res = handlers.dispatch(
                "entrypoints", {"format": "compact", "max_tokens": 200, "offset": offset}
            )
            assert estimate_tokens(res["text"]) <= 200
            page_rows = [
                ln
                for ln in res["text"].splitlines()[2:]
                if not ln.startswith("! ") and not ln.startswith("... truncated:")
            ]
            assert len(page_rows) == res["returned"] > 0
            seen_rows.extend(page_rows)
            if not res["truncated"]:
                break
            offset += res["returned"]

        assert len(seen_rows) == 18
        assert len(set(seen_rows)) == 18

        past_end = handlers.dispatch("entrypoints", {"format": "compact", "offset": 99})
    finally:
        handlers.close()

    assert past_end["found"] is True
    assert past_end["returned"] == 0
    assert past_end["omitted"] == 0
    assert past_end["truncated"] is False
    assert "(offset=99 >= total=18)" in past_end["text"]


def test_entrypoints_compact_auth_conflicts_and_non_http_rows(tmp_path: Path) -> None:
    repo, cache_dir = _seed_entrypoints_repo(
        tmp_path, http_count=4, job_count=1, include_conflict=True
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("entrypoints", {"format": "compact"})
    finally:
        handlers.close()

    text = res["text"]
    assert res["conflicts_count"] == 1
    assert "http=6 (protected=2 public=2 optional=1 not_determined=1) other=1 conflicts=1" in text
    assert "auth=protected(g1,g2,+1; app.py:1)" in text
    assert "auth=not_determined(unresolved_guard)" in text
    assert "[job] sync_job_0 | tasks.sync_orders @ worker.py:5 | rule:python.celery" in text
    conflict_rows = [ln for ln in text.splitlines() if "/api/v1/orders/" in ln]
    assert len(conflict_rows) == 2
    assert all("auth_conflict" in ln for ln in conflict_rows)


def test_entrypoints_warnings_and_json_staleness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, cache_dir = _seed_entrypoints_repo(
        tmp_path, http_count=4, job_count=0, include_warnings=True
    )
    monkeypatch.setattr("arch_indexer.query.git_head", lambda _root: "cafebabe00001111")
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        compact_res = handlers.dispatch("entrypoints", {"format": "compact"})
        json_res = handlers.dispatch("entrypoints", {"format": "json"})
    finally:
        handlers.close()

    assert "! stale:" in compact_res["text"]
    assert "! coverage_warnings=1:" in compact_res["text"]
    assert "! unread_files=1: broken.py (syntax_errors)" in compact_res["text"]
    assert compact_res["staleness_warning"] is not None
    assert json_res["staleness_warning"] == compact_res["staleness_warning"]


def test_entrypoints_filters_limit_and_json_offset(tmp_path: Path) -> None:
    repo, cache_dir = _seed_entrypoints_repo(tmp_path, http_count=6, job_count=2)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        filtered = handlers.dispatch(
            "entrypoints", {"format": "compact", "module": "worker", "kind": "job", "grep": "job_1"}
        )
        assert filtered["total"] == 1
        assert (
            "http=0 (protected=0 public=0 optional=0 not_determined=0) other=1" in filtered["text"]
        )

        high_limit = handlers.dispatch("entrypoints", {"format": "json", "limit": 1000})
        assert high_limit["total"] == 8

        paged_json = handlers.dispatch("entrypoints", {"format": "json", "offset": 3, "limit": 2})
        assert paged_json["total"] == 8
        assert paged_json["returned"] == 2
        assert "staleness_warning" not in paged_json
    finally:
        handlers.close()


@pytest.mark.parametrize(
    ("bad_args", "err_match"),
    [
        ({"limit": 2001}, "limit"),
        ({"format": "yaml"}, "format"),
        ({"offset": -1}, "offset"),
        ({"max_tokens": 50}, "max_tokens"),
    ],
)
def test_entrypoints_invalid_paging_and_format_args(
    tmp_path: Path, bad_args: dict[str, Any], err_match: str
) -> None:
    repo, cache_dir = _seed_entrypoints_repo(tmp_path, http_count=2, job_count=0)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        with pytest.raises(McpToolError, match=err_match):
            handlers.dispatch("entrypoints", bad_args)
    finally:
        handlers.close()


def test_entrypoints_compact_omitted_limit_caps_at_2000_rows(tmp_path: Path) -> None:
    repo, cache_dir = _seed_entrypoints_repo(tmp_path, http_count=0, job_count=0)
    with IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db") as store:
        store.conn.executemany(
            "INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line, "
            "symbol_fqname, auth_symbols_json, confidence, rule_id, auth_status, "
            "auth_status_reason, auth_evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "job",
                    f"j{i}",
                    "",
                    f"j{i}",
                    "app.py",
                    1,
                    None,
                    "[]",
                    "high",
                    None,
                    None,
                    None,
                    None,
                )
                for i in range(2005)
            ],
        )
        store.conn.commit()
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("entrypoints", {"format": "compact", "max_tokens": 16000})
    finally:
        handlers.close()

    assert res["total"] == 2005
    assert res["returned"] == 2000
    assert res["omitted"] == 5
    assert res["truncated"] is True


def test_entrypoints_option_c_transport_defaults_and_stdio_framing(tmp_path: Path) -> None:
    repo, cache_dir = _seed_entrypoints_repo(tmp_path, http_count=4, job_count=1)

    py_handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        schemas = {s["name"]: s for s in py_handlers.tool_schemas()}
        assert schemas["entrypoints"]["inputSchema"]["properties"]["format"]["default"] == "json"
        assert ENTRYPOINTS_SCHEMA["inputSchema"]["properties"]["format"]["default"] == "json"
        py_res = py_handlers.dispatch("entrypoints", {})
        assert "entrypoints" in py_res
    finally:
        py_handlers.close()

    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "entrypoints", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "entrypoints", "arguments": {"format": "json"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "entrypoints", "arguments": {"format": "invalid"}},
        },
    ]
    stdin = io.StringIO("".join(json.dumps(f) + "\n" for f in frames))
    stdout = io.StringIO()
    assert serve_stdio(repo, cache_dir=cache_dir, stdin=stdin, stdout=stdout) == 0
    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]

    stdio_schemas = {s["name"]: s for s in responses[0]["result"]["tools"]}
    assert (
        stdio_schemas["entrypoints"]["inputSchema"]["properties"]["format"]["default"] == "compact"
    )

    ep_text = responses[1]["result"]["content"][0]["text"]
    assert ep_text.startswith("# entrypoints ")
    assert "\n" in ep_text
    with pytest.raises(json.JSONDecodeError):
        json.loads(ep_text)

    ep_json = json.loads(responses[2]["result"]["content"][0]["text"])
    assert "entrypoints" in ep_json
    assert responses[3]["error"]["code"] == -32602


def test_entrypoints_compact_determinism_and_warm_latency(tmp_path: Path) -> None:
    repo, cache_dir = _seed_entrypoints_repo(
        tmp_path, http_count=20, job_count=4, include_conflict=True
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        first = handlers.dispatch("entrypoints", {"format": "compact"})["text"]
        t0 = time.perf_counter()
        second = handlers.dispatch("entrypoints", {"format": "compact"})["text"]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        handlers.close()

    assert first == second
    assert elapsed_ms < 50.0


@pytest.mark.parametrize(
    ("columns", "expected"),
    [
        ("confidence TEXT, rule_id TEXT", {1: ("high", "r1"), 2: (None, "r2")}),
        ("confidence TEXT", {1: ("high", None), 2: (None, None)}),
        ("rule_id TEXT", {1: (None, "r1"), 2: (None, "r2")}),
        ("other TEXT", {}),
    ],
)
def test_fetch_entrypoint_meta_partial_columns(
    columns: str, expected: dict[int, tuple[str | None, str | None]]
) -> None:
    import sqlite3

    from arch_indexer.mcp import query_handlers

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(f"CREATE TABLE entrypoints (id INTEGER PRIMARY KEY, {columns})")
    names = [c.split()[0] for c in columns.split(", ")]
    values = {"confidence": ("high", None), "rule_id": ("r1", "r2"), "other": ("x", "y")}
    for idx, ep_id in enumerate((1, 2, 3)):
        row = [ep_id] + [values[n][idx] if idx < 2 else None for n in names]
        conn.execute(
            f"INSERT INTO entrypoints (id, {', '.join(names)}) VALUES "
            f"({', '.join('?' for _ in row)})",
            row,
        )
    assert query_handlers._fetch_entrypoint_meta(conn, [1, 2, 99]) == expected
    assert query_handlers._fetch_entrypoint_meta(conn, []) == {}
