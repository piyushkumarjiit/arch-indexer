"""Honesty tests for framework coverage diagnostics and PR check rendering (S0-2)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.checks.pr_check_render import format_pr_check_markdown
from arch_indexer.graph import build_graph
from arch_indexer.store import IndexStore


def _seed_store(
    tmp_path: Path,
    *,
    files: list[dict[str, str]],
    entrypoints: list[dict[str, object]] | None = None,
) -> IndexStore:
    db_path = tmp_path / "index.db"
    store = IndexStore(db_path)
    store.insert_files(
        [
            {
                "path": f["path"],
                "language": f["language"],
                "module": f.get("module", "app"),
                "tier": "tree-sitter",
                "sha256": "deadbeef",
                "line_count": 10,
                "unit_id": f.get("unit_id"),
                "ecosystem": f.get("ecosystem"),
            }
            for f in files
        ]
    )
    if entrypoints:
        store.insert_entrypoints(entrypoints)
    return store


def test_unsupported_framework_fires_with_route_present_falcon(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["falcon>=3.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.py").write_text("class Health:\n    pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "app/routes.py",
                "language": "python",
                "unit_id": "python:app",
                "ecosystem": "pypi",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /health",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "app/routes.py",
                "line": 1,
                "symbol_fqname": "app.routes.health",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["framework"] == "falcon"
    assert diags[0]["reason"] == "unsupported_framework"


def test_unsupported_framework_fires_with_route_present_pocketbase(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/pocketbase/pocketbase v0.22.0\n",
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text("package main\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "main.go",
                "language": "go",
                "unit_id": "go:root",
                "ecosystem": "go",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /ping",
                "method": "GET",
                "route_or_trigger": "/ping",
                "file_path": "main.go",
                "line": 1,
                "symbol_fqname": "main.ping",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["framework"] == "pocketbase"
    assert diags[0]["reason"] == "unsupported_framework"


def test_unsupported_framework_falcon_fires_despite_shared_manifest_routes(
    tmp_path: Path,
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110", "falcon>=3.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "routes.py").write_text("def health(): pass\n", encoding="utf-8")
    (tmp_path / "ninja_api").mkdir()
    (tmp_path / "ninja_api" / "views.py").write_text("def items(): pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "api/routes.py",
                "language": "python",
                "unit_id": "python:api",
                "ecosystem": "pypi",
            },
            {
                "path": "ninja_api/views.py",
                "language": "python",
                "unit_id": "python:ninja_api",
                "ecosystem": "pypi",
            },
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /health",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "api/routes.py",
                "line": 1,
                "symbol_fqname": "api.routes.health",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    unsupported = [
        d for d in graph["coverage_diagnostics"] if d["reason"] == "unsupported_framework"
    ]
    assert {d["framework"] for d in unsupported} == {"falcon"}


def test_django_ninja_and_aiohttp_no_longer_flagged_unsupported(tmp_path: Path) -> None:
    """W3-2 extracts Django Ninja and aiohttp routes, so neither is an unsupported framework."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\n'
        'dependencies = ["django-ninja>=1.0", "aiohttp>=3.9", "falcon>=3.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "routes.py").write_text("def health(): pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "api/routes.py",
                "language": "python",
                "unit_id": "python:api",
                "ecosystem": "pypi",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /api/health",
                "method": "GET",
                "route_or_trigger": "/api/health",
                "file_path": "api/routes.py",
                "line": 1,
                "symbol_fqname": "api.routes.health",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    unsupported = {
        d["framework"]
        for d in graph["coverage_diagnostics"]
        if d["reason"] == "unsupported_framework"
    }
    # falcon is a still-unsupported control proving the diagnostic path is live.
    assert unsupported == {"falcon"}


def test_low_route_coverage_0_of_4_fires(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110"]\n',
        encoding="utf-8",
    )
    (tmp_path / "routes").mkdir()
    names = ["users.py", "orders.py", "items.py", "billing.py"]
    for name in names:
        (tmp_path / "routes" / name).write_text("def handler(): pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": f"routes/{name}",
                "language": "python",
                "unit_id": "python:app",
                "ecosystem": "pypi",
            }
            for name in names
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["reason"] == "low_route_coverage"
    assert diags[0]["framework"] == "fastapi"


def test_low_route_coverage_1_of_5_fires_while_1_of_4_does_not(tmp_path: Path) -> None:
    for subdir, file_count, expect_diag in [("five", 5, True), ("four", 4, False)]:
        root = tmp_path / subdir
        root.mkdir()
        (root / "pyproject.toml").write_text(
            '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110"]\n',
            encoding="utf-8",
        )
        (root / "routes").mkdir()
        names = [f"r{i}.py" for i in range(file_count)]
        for name in names:
            (root / "routes" / name).write_text("def handler(): pass\n", encoding="utf-8")

        store = _seed_store(
            root,
            files=[
                {
                    "path": f"routes/{name}",
                    "language": "python",
                    "unit_id": "python:app",
                    "ecosystem": "pypi",
                }
                for name in names
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "GET /r0",
                    "method": "GET",
                    "route_or_trigger": "/r0",
                    "file_path": "routes/r0.py",
                    "line": 1,
                    "symbol_fqname": "routes.r0.handler",
                }
            ],
        )
        try:
            graph = build_graph(store, root, evaluate_rules=False)
        finally:
            store.close()

        diags = graph["coverage_diagnostics"]
        if expect_diag:
            assert len(diags) == 1
            assert diags[0]["reason"] == "low_route_coverage"
            assert diags[0]["framework"] == "fastapi"
        else:
            assert diags == []


def test_low_route_coverage_excludes_fallback_non_keyword_files(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110"]\n',
        encoding="utf-8",
    )
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "health.py").write_text("def health(): pass\n", encoding="utf-8")
    (tmp_path / "utils").mkdir()
    util_names = ["a.py", "b.py", "c.py", "d.py", "e.py"]
    for name in util_names:
        (tmp_path / "utils" / name).write_text("x = 1\n", encoding="utf-8")

    files = [
        {
            "path": "routes/health.py",
            "language": "python",
            "unit_id": "python:app",
            "ecosystem": "pypi",
        },
        *[
            {
                "path": f"utils/{name}",
                "language": "python",
                "unit_id": "python:app",
                "ecosystem": "pypi",
            }
            for name in util_names
        ],
    ]
    store = _seed_store(
        tmp_path,
        files=files,
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /health",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "routes/health.py",
                "line": 1,
                "symbol_fqname": "routes.health.health",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []


def test_pr_check_render_renders_low_route_coverage_and_file_scan_skipped() -> None:
    report = {
        "schema_version": "pr-check.v1",
        "status": "ok",
        "base_sha": "1111111",
        "head_sha": "2222222",
        "tool_version": "0.1.0",
        "summary": {
            "new_high": 0,
            "new_medium": 0,
            "new_low": 0,
            "untouched_count": 0,
            "suppressed_count": 0,
            "preexisting_count": 0,
        },
        "delta": {"changed_files": 1},
        "findings": [],
        "blast_radius": {},
        "coverage_diagnostics": [
            {
                "unit_id": "python:app",
                "reason": "low_route_coverage",
                "framework": "fastapi",
                "manifest_evidence": {"file": "pyproject.toml", "line": 3},
            },
            {
                "unit_id": "java:api",
                "reason": "file_scan_skipped",
                "framework": "TdApi.java",
                "manifest_evidence": {"file": "api/TdApi.java", "line": 1},
            },
        ],
    }

    md = format_pr_check_markdown(report)
    assert "low_route_coverage" in md
    assert "file_scan_skipped" in md
