# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Step 5a round-2 PR-2 compact api_inventory fixes and format=json guard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.arch_map import estimate_tokens
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _seed_repo(
    tmp_path: Path,
    *,
    ep_rows: list[tuple[Any, ...]],
    files: list[dict[str, Any]] | None = None,
    unread_files: list[dict[str, str]] | None = None,
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    cache_dir = tmp_path / "cache"
    docs_dir = repo / "docs"
    docs_dir.mkdir()
    (repo / "app.py").write_text("def handler():\n    return None\n", encoding="utf-8")

    file_rows = files or [
        {
            "path": "app.py",
            "language": "python",
            "module": "app",
            "tier": "tree-sitter",
            "line_count": 50,
            "sha256": "h1",
        }
    ]
    with IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db") as store:
        store.set_meta("created_at_commit", "deadbeef12345678")
        store.set_meta("include_tests", "0")
        if unread_files is not None:
            store.set_meta("unread_files_json", json.dumps(unread_files))
        store.insert_files(file_rows)
        store.conn.executemany(
            "INSERT INTO entrypoints(kind, name, method, route_or_trigger, file_path, line, "
            "symbol_fqname, auth_symbols_json, confidence, rule_id, auth_status, "
            "auth_status_reason, auth_evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ep_rows,
        )
        store.conn.commit()
    (docs_dir / "graph.json").write_text(
        json.dumps({"schema_version": "1.0", "nodes": [], "edges": [], "coverage_diagnostics": []}),
        encoding="utf-8",
    )
    return repo, cache_dir


def test_non_http_rows_excluded_from_not_determined_and_surfaced_as_other(tmp_path: Path) -> None:
    ep_rows: list[tuple[Any, ...]] = [
        (
            "http",
            "get_items",
            "GET",
            "/api/items",
            "app.py",
            10,
            "app.views.list_items",
            json.dumps(["login_required"]),
            "high",
            "builtin:python.django",
            "protected",
            None,
            json.dumps(["app.py:10"]),
        ),
        (
            "cli",
            "cli_cmd",
            "",
            "manage",
            "cli.py",
            5,
            "app.cli.main",
            "[]",
            "high",
            "builtin:python.cli",
            None,
            None,
            None,
        ),
        (
            "main",
            "main_fn",
            "",
            "__main__",
            "main.py",
            1,
            "app.main.run",
            "[]",
            "high",
            "builtin:python.main",
            None,
            None,
            None,
        ),
        (
            "job",
            "nightly",
            "",
            "nightly",
            "jobs.py",
            3,
            "app.jobs.nightly",
            "[]",
            "high",
            "builtin:python.job",
            None,
            None,
            None,
        ),
    ]
    repo, cache_dir = _seed_repo(tmp_path, ep_rows=ep_rows)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact"})
    finally:
        handlers.close()

    line1 = res["text"].splitlines()[0]
    assert "total=4 " in line1
    assert "protected=1 " in line1
    assert "not_determined=0 " in line1
    assert "other=3" in line1


def test_base_dir_activation_and_omission(tmp_path: Path) -> None:
    prefix = "backend/server/services/api/v1/controllers/"
    long_rows: list[tuple[Any, ...]] = [
        (
            "http",
            f"ep_{i}",
            "GET",
            f"/api/v1/items/{i}",
            f"{prefix}items_{i}.py",
            10 + i,
            f"svc.items.handler_{i}",
            json.dumps(["require_auth"]),
            "high",
            "builtin:python.django",
            "protected",
            None,
            json.dumps([f"{prefix}auth_guard.py:{20 + i}"]),
        )
        for i in range(8)
    ]
    long_rows.append(
        (
            "http",
            "ep_outside",
            "GET",
            "/healthz",
            "health/views.py",
            4,
            "health.views.check",
            "[]",
            "high",
            "builtin:python.django",
            "public",
            "no_guard_decorator_found",
            None,
        )
    )
    repo_long, cache_long = _seed_repo(tmp_path / "long", ep_rows=long_rows)
    h_long = ReadOnlyMcpHandlers(repo_long, cache_dir=cache_long)
    try:
        res_long = h_long.dispatch("api_inventory", {"format": "compact"})
    finally:
        h_long.close()

    lines_long = res_long["text"].splitlines()
    assert f"; base_dir={prefix}" in lines_long[1]
    assert "@ items_0.py:10" in res_long["text"]
    assert "auth=protected(require_auth; auth_guard.py:20)" in res_long["text"]
    assert "@ health/views.py:4" in res_long["text"]

    short_rows: list[tuple[Any, ...]] = [
        (
            "http",
            f"s_{i}",
            "GET",
            f"/s/{i}",
            "api/v.py",
            10 + i,
            f"api.h_{i}",
            "[]",
            "high",
            "builtin:python.django",
            "public",
            "no_guard_decorator_found",
            None,
        )
        for i in range(3)
    ]
    repo_short, cache_short = _seed_repo(tmp_path / "short", ep_rows=short_rows)
    h_short = ReadOnlyMcpHandlers(repo_short, cache_dir=cache_short)
    try:
        res_short = h_short.dispatch("api_inventory", {"format": "compact"})
    finally:
        h_short.close()

    assert "base_dir=" not in res_short["text"].splitlines()[1]
    assert "@ api/v.py:10" in res_short["text"]


def test_action_header_paths_all_verified_and_tight_budget(tmp_path: Path) -> None:
    nd_rows: list[tuple[Any, ...]] = [
        (
            "http",
            "prot",
            "GET",
            "/api/protected",
            "routes/protected_views.py",
            10,
            "routes.protected_views.get",
            json.dumps(["IsAuthenticated"]),
            "high",
            "builtin:python.drf",
            "protected",
            None,
            json.dumps(["routes/protected_views.py:5"]),
        ),
        (
            "http",
            "drf_open",
            "GET",
            "/api/open",
            "routes/open_views.py",
            20,
            "routes.open_views.get",
            "[]",
            "high",
            "builtin:python.drf",
            "not_determined",
            "drf_permission_open",
            None,
        ),
        (
            "http",
            "unres",
            "POST",
            "/api/unres",
            "routes/custom_views.py",
            30,
            "routes.custom_views.post",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
    ]
    repo_nd, cache_nd = _seed_repo(tmp_path / "nd", ep_rows=nd_rows)
    h_nd = ReadOnlyMcpHandlers(repo_nd, cache_dir=cache_nd)
    try:
        res_nd = h_nd.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
        res_tight = h_nd.dispatch("api_inventory", {"format": "compact", "max_tokens": 200})
    finally:
        h_nd.close()

    action_line = res_nd["text"].splitlines()[2]
    assert action_line.startswith("# action: ")
    assert "inspect 1 file(s) for unresolved not_determined: routes/custom_views.py" in action_line
    assert (
        "1 drf_permission_open row(s) allow anonymous at DRF permission layer "
        "(handler bodies not read)"
    ) in action_line
    assert "routes/open_views.py" not in action_line
    assert "routes/protected_views.py" not in action_line

    assert estimate_tokens(res_tight["text"]) <= 200
    assert "# action:" not in res_tight["text"]

    verified_rows: list[tuple[Any, ...]] = [
        (
            "http",
            "v1",
            "GET",
            "/api/v1/ok",
            "backend/routes/ok.py",
            10,
            "backend.routes.ok.get",
            json.dumps(["login_required"]),
            "high",
            "builtin:python.django",
            "protected",
            None,
            json.dumps(["backend/routes/ok.py:5"]),
        ),
        (
            "http",
            "v2",
            "GET",
            "/api/v1/pub",
            "backend/routes/pub.py",
            20,
            "backend.routes.pub.get",
            "[]",
            "high",
            "builtin:python.django",
            "public",
            "no_guard_decorator_found",
            None,
        ),
    ]
    repo_v, cache_v = _seed_repo(
        tmp_path / "verified",
        ep_rows=verified_rows,
        unread_files=[{"file": "scripts/dev_tool.py", "reason": "syntax_errors"}],
    )
    h_v = ReadOnlyMcpHandlers(repo_v, cache_dir=cache_v)
    try:
        res_v = h_v.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
    finally:
        h_v.close()

    v_action = res_v["text"].splitlines()[2]
    assert (
        v_action == "# action: all 2 HTTP routes have static-verified auth; "
        "unread_files are outside route dirs"
    )


def test_estimated_tokens_dense_telemetry(tmp_path: Path) -> None:
    rows: list[tuple[Any, ...]] = [
        (
            "http",
            f"r_{i}",
            "GET",
            f"/r/{i}",
            "app.py",
            10 + i,
            f"app.h_{i}",
            "[]",
            "high",
            "builtin:python.django",
            "public",
            "no_guard_decorator_found",
            None,
        )
        for i in range(5)
    ]
    repo, cache_dir = _seed_repo(tmp_path, ep_rows=rows)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
    finally:
        handlers.close()

    text = res["text"]
    assert res["estimated_tokens"] == estimate_tokens(text)
    assert res["estimated_tokens"] <= 2000
    assert res["estimated_tokens_dense"] == (len(text) + 1) // 2


def test_api_inventory_format_guard_and_tools_list_budget(tmp_path: Path) -> None:
    repo, cache_dir = _seed_repo(tmp_path, ep_rows=[])
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, default_format="compact")
    try:
        schemas = handlers.tool_schemas()
    finally:
        handlers.close()

    serialized = json.dumps(schemas)
    assert len(serialized) < 6500
    by_name = {s["name"]: s for s in schemas}
    fmt_prop = by_name["api_inventory"]["inputSchema"]["properties"]["format"]
    assert fmt_prop["default"] == "compact"
    assert "never for full inventories" in fmt_prop["description"]


def test_action_header_overlap_count_deduplicates_files(tmp_path: Path) -> None:
    rows: list[tuple[Any, ...]] = [
        (
            "http",
            "other_a1",
            "GET",
            "/api/a1",
            "a.py",
            10,
            "app.a.h1",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "other_a2",
            "GET",
            "/api/a2",
            "a.py",
            11,
            "app.a.h2",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "other_b",
            "GET",
            "/api/b",
            "b.py",
            12,
            "app.b.h",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "other_c",
            "GET",
            "/api/c",
            "c.py",
            13,
            "app.c.h",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "other_d",
            "GET",
            "/api/d",
            "d.py",
            14,
            "app.d.h",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "other_e",
            "GET",
            "/api/e",
            "e.py",
            15,
            "app.e.h",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "other_f",
            "GET",
            "/api/f",
            "f.py",
            16,
            "app.f.h",
            "[]",
            "high",
            "builtin:python.django",
            "not_determined",
            "unresolved_guard",
            None,
        ),
        (
            "http",
            "drf_g",
            "GET",
            "/api/g",
            "g.py",
            20,
            "app.g.h",
            "[]",
            "high",
            "builtin:python.drf",
            "not_determined",
            "drf_permission_open",
            None,
        ),
        (
            "http",
            "drf_h",
            "GET",
            "/api/h",
            "h.py",
            21,
            "app.h.h",
            "[]",
            "high",
            "builtin:python.drf",
            "not_determined",
            "drf_permission_open",
            None,
        ),
    ]
    repo, cache_dir = _seed_repo(tmp_path, ep_rows=rows)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
    finally:
        handlers.close()

    action_line = res["text"].splitlines()[2]
    assert (
        "inspect 6 file(s) for unresolved not_determined: a.py, b.py, c.py, d.py, e.py (+1 more)"
        in action_line
    )
    assert (
        "2 drf_permission_open row(s) allow anonymous at DRF permission layer "
        "(handler bodies not read)"
    ) in action_line
    assert "g.py" not in action_line
    assert "h.py" not in action_line


def test_action_header_drf_open_only_omits_inspect(tmp_path: Path) -> None:
    rows: list[tuple[Any, ...]] = [
        (
            "http",
            "drf_a",
            "GET",
            "/api/a",
            "routes/drf_a.py",
            10,
            "routes.drf_a.get",
            "[]",
            "high",
            "builtin:python.drf",
            "not_determined",
            "drf_permission_open",
            None,
        ),
        (
            "http",
            "drf_b",
            "POST",
            "/api/b",
            "routes/drf_b.py",
            20,
            "routes.drf_b.post",
            "[]",
            "high",
            "builtin:python.drf",
            "not_determined",
            "drf_permission_open",
            None,
        ),
    ]
    repo, cache_dir = _seed_repo(tmp_path, ep_rows=rows)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
    finally:
        handlers.close()

    action_line = res["text"].splitlines()[2]
    assert action_line.startswith("# action: ")
    assert (
        "protected/public/optional rows are static-verified (except rule:route_source:openapi)"
        in action_line
    )
    assert "inspect" not in action_line
    assert (
        "2 drf_permission_open row(s) allow anonymous at DRF permission layer "
        "(handler bodies not read)"
    ) in action_line
    assert "routes/drf_a.py" not in action_line


def test_action_header_unreadable_dir_overlap_with_route_dirs(tmp_path: Path) -> None:
    verified_rows: list[tuple[Any, ...]] = [
        (
            "http",
            "v1",
            "GET",
            "/api/v1/ok",
            "backend/routes/ok.py",
            10,
            "backend.routes.ok.get",
            json.dumps(["login_required"]),
            "high",
            "builtin:python.django",
            "protected",
            None,
            json.dumps(["backend/routes/ok.py:5"]),
        ),
    ]
    for name, unread_dir, expected_tail in (
        ("exact", "backend/routes", "inspect unread_files in route dirs"),
        ("ancestor", "backend", "inspect unread_files in route dirs"),
        ("outside", "scripts", "unread_files are outside route dirs"),
    ):
        repo, cache_dir = _seed_repo(
            tmp_path / name,
            ep_rows=verified_rows,
            unread_files=[{"file": unread_dir, "reason": "unreadable_dir"}],
        )
        handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
        try:
            res = handlers.dispatch("api_inventory", {"format": "compact", "max_tokens": 2000})
        finally:
            handlers.close()

        action_line = res["text"].splitlines()[2]
        assert action_line.endswith(expected_tail), f"{name}: {action_line}"
