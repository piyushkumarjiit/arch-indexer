# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for unread-file reporting in indexing and AI audit (PR 1)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.checks.arch import ArchCheckReport, format_arch_report_text
from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_OK, main
from arch_indexer.core.bundle import _normalize_health
from arch_indexer.sarif_export import arch_report_to_sarif

_SKIP_ROOT = pytest.mark.skipif(os.geteuid() == 0, reason="chmod 0000/0111 does not restrict root")


def _index_repo(repo: Path, cache: Path, *, force_full: bool = False) -> int:
    argv = ["index", str(repo), "--tier2-only", "--offline", "--cache-dir", str(cache)]
    if force_full:
        argv.append("--force-full")
    rc = main(argv)
    assert rc in (EXIT_OK, EXIT_DELTA_DETECTED)
    return rc


def _load_graph(repo: Path) -> dict[str, Any]:
    return json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))


@_SKIP_ROOT
def test_locked_file_is_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    locked = repo / "app" / "locked.py"
    locked.write_text("def hidden():\n    return 2\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        _index_repo(repo, cache, force_full=True)
        # Second index run with the file still locked must not crash.
        _index_repo(repo, cache)
        report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert any(
            u["file"] == "app/locked.py" and u["check"] == "index" and u["reason"] == "unreadable"
            for u in report["unread_files"]
        )
        assert report["files_not_checked"] >= 1
        assert report["coverage_diagnostics"] == []
    finally:
        locked.chmod(0o644)


@_SKIP_ROOT
def test_locked_docker_compose_is_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    compose = repo / "docker-compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx\n", encoding="utf-8")
    compose.chmod(0o000)
    try:
        _index_repo(repo, cache, force_full=True)
        report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert any(
            u["file"] == "docker-compose.yml"
            and u["check"] == "index"
            and u["reason"] == "unreadable"
            for u in report["unread_files"]
        )
    finally:
        compose.chmod(0o644)


def test_large_file_is_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "big.py").write_text("x = 1\n" * 60000, encoding="utf-8")
    _index_repo(repo, cache, force_full=True)
    report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    assert {
        "file": "big.py",
        "check": "secrets",
        "reason": "too_large",
    } in report["unread_files"]


def test_nul_file_is_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "nul.py").write_bytes(b"SECRET = 'abc'\n\x00\n")
    _index_repo(repo, cache, force_full=True)
    report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    assert {
        "file": "nul.py",
        "check": "secrets",
        "reason": "binary",
    } in report["unread_files"]


def test_deleted_file_is_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    gone = repo / "gone.py"
    gone.write_text("x = 1\n", encoding="utf-8")
    _index_repo(repo, cache, force_full=True)
    graph = _load_graph(repo)
    gone.unlink()
    report = run_ai_audit(graph, repo, cache_dir=cache)
    assert {
        "file": "gone.py",
        "check": "secrets",
        "reason": "missing",
    } in report["unread_files"]


def test_syntax_error_file_is_listed_with_line(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "broken.py").write_text(
        "def ok():\n    return 1\n\ndef bad(:\n    pass\n", encoding="utf-8"
    )
    (repo / "broken.go").write_text("package main\n\nfunc broken( {\n}\n", encoding="utf-8")
    _index_repo(repo, cache, force_full=True)
    report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    py_entries = [
        u
        for u in report["unread_files"]
        if u["file"] == "broken.py" and u["reason"] == "syntax_errors"
    ]
    go_entries = [
        u
        for u in report["unread_files"]
        if u["file"] == "broken.go" and u["reason"] == "syntax_errors"
    ]
    assert len(py_entries) == 1
    assert py_entries[0]["check"] == "index"
    assert py_entries[0]["line"] == 4
    assert len(go_entries) == 1
    assert go_entries[0]["check"] == "index"
    assert go_entries[0]["line"] == 3


def test_no_index_says_not_run(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    report = run_ai_audit({"nodes": [], "edges": []}, repo, cache_dir=cache)
    assert report["not_run"] == ["secrets", "unprotected_routes"]
    assert report["unread_files"] == []
    assert report["files_not_checked"] == 0


def test_text_output_names_unread_files() -> None:
    report = ArchCheckReport(
        modules_checked=0,
        entrypoints_checked=0,
        forbid_rules_checked=0,
        ai_audit={
            "summary": {
                "dead_fe_routes": 0,
                "unwired_handlers": 0,
                "filtered_noise_violations": 0,
                "unprotected_mutating_routes": 0,
                "potential_secrets": 0,
            },
            "unread_files": [
                {"file": "app/locked.py", "check": "index", "reason": "unreadable"},
                {"file": "app/big.py", "check": "secrets", "reason": "too_large"},
            ],
            "files_not_checked": 2,
            "not_run": [],
        },
    )
    text = format_arch_report_text(report)
    assert "not checked: 2 file(s): app/locked.py (unreadable), app/big.py (too_large)" in text


@_SKIP_ROOT
def test_incremental_run_keeps_unread_entry(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    (repo / "app").mkdir(parents=True)
    ok = repo / "app" / "ok.py"
    ok.write_text("from . import other\n\ndef ok():\n    return 1\n", encoding="utf-8")
    locked = repo / "app" / "locked.py"
    locked.write_text("def hidden():\n    return 2\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        _index_repo(repo, cache, force_full=True)
        # Modify another file and run incremental index with locked.py still locked.
        ok.write_text("from . import other\n\ndef ok():\n    return 42\n", encoding="utf-8")
        _index_repo(repo, cache)
        report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert any(
            u["file"] == "app/locked.py" and u["check"] == "index" and u["reason"] == "unreadable"
            for u in report["unread_files"]
        )
    finally:
        locked.chmod(0o644)


def test_infra_files_are_not_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (repo / "settings.py").write_text("DEBUG = False\n", encoding="utf-8")
    (repo / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    (repo / "docker-compose.yml").write_text("services:\n  web:\n    build: .\n", encoding="utf-8")
    _index_repo(repo, cache, force_full=True)
    report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    assert report["unread_files"] == []
    assert report["files_not_checked"] == 0
    assert report["not_run"] == []


@_SKIP_ROOT
def test_deleting_locked_file_clears_unread_entry(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    locked = repo / "locked.py"
    locked.write_text("def hidden():\n    return 2\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        _index_repo(repo, cache, force_full=True)
        report1 = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert any(u["file"] == "locked.py" for u in report1["unread_files"])
        locked.unlink()
        _index_repo(repo, cache)
        report2 = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert report2["unread_files"] == []
    finally:
        if locked.exists():
            locked.chmod(0o644)


@_SKIP_ROOT
def test_unreadable_dir_is_listed(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    sub = repo / "sub"
    sub.mkdir()
    (sub / "secret.py").write_text("def s():\n    return 1\n", encoding="utf-8")
    sub.chmod(0o111)
    try:
        _index_repo(repo, cache, force_full=True)
        report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert {
            "file": "sub",
            "check": "index",
            "reason": "unreadable_dir",
        } in report["unread_files"]
    finally:
        sub.chmod(0o755)


@_SKIP_ROOT
@pytest.mark.parametrize("mode", [0o111, 0o000])
def test_unreadable_dir_is_listed_in_git_repo(tmp_path: Path, mode: int) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    sub = repo / "sub"
    sub.mkdir()
    (sub / "tracked.py").write_text("def t():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "ok.py", "sub/tracked.py"], cwd=repo, check=True)
    (sub / "untracked.py").write_text("def u():\n    return 2\n", encoding="utf-8")
    sub.chmod(mode)
    try:
        _index_repo(repo, cache, force_full=True)
        report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert {
            "file": "sub",
            "check": "index",
            "reason": "unreadable_dir",
        } in report["unread_files"]
    finally:
        sub.chmod(0o755)


@_SKIP_ROOT
def test_secret_scan_permission_denied_parent_is_unreadable(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    sub = repo / "sub"
    sub.mkdir()
    (sub / "secret.py").write_text("def s():\n    return 1\n", encoding="utf-8")
    _index_repo(repo, cache, force_full=True)
    sub.chmod(0o000)
    try:
        report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
        assert {
            "file": "sub/secret.py",
            "check": "secrets",
            "reason": "unreadable",
        } in report["unread_files"]
        assert not any(
            u["file"] == "sub/secret.py" and u["reason"] == "missing"
            for u in report["unread_files"]
        )
    finally:
        sub.chmod(0o755)


def test_public_mutating_routes_without_login_and_summary_keys(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.post('/items')\n"
        "def create_item():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    _index_repo(repo, cache, force_full=True)
    report = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    assert set(report["summary"]) == {
        "dead_fe_routes",
        "unwired_handlers",
        "total_dead_routes",
        "unprotected_mutating_routes",
        "potential_secrets",
    }
    assert report["public_mutating_routes_in_files_without_login"] == 1
    assert report["unread_files"] == []


def test_sarif_notifications_and_bundle_health_unread_files() -> None:
    unread = [{"file": "app/locked.py", "check": "index", "reason": "unreadable"}]
    report = ArchCheckReport(
        modules_checked=0,
        entrypoints_checked=0,
        forbid_rules_checked=0,
        ai_audit={
            "unread_files": unread,
            "not_run": ["secrets"],
        },
    )
    sarif = arch_report_to_sarif(report)
    run = sarif["runs"][0]
    assert run["results"] == []
    notifications = run["invocations"][0]["toolExecutionNotifications"]
    assert len(notifications) == 1
    assert "app/locked.py" in notifications[0]["message"]["text"]

    norm = _normalize_health({"unread_files": unread, "not_run": ["secrets"]}, [])
    assert norm["unread_files"] == unread
    assert norm["not_run"] == ["secrets"]


def test_syntax_error_file_takes_fast_path_on_second_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import arch_indexer.indexer as indexer_mod

    repo, cache = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    (repo / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (repo / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    _index_repo(repo, cache, force_full=True)
    report1 = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    expected_entry = {"file": "broken.py", "check": "index", "reason": "syntax_errors", "line": 1}
    assert expected_entry in report1["unread_files"]

    def _fail_if_rebuilt(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("expected second index without changes to take fast_path_ok")

    monkeypatch.setattr(indexer_mod, "build_graph", _fail_if_rebuilt)
    _index_repo(repo, cache)
    report2 = run_ai_audit(_load_graph(repo), repo, cache_dir=cache)
    assert expected_entry in report2["unread_files"]


@_SKIP_ROOT
def test_collect_unit_unread_distinguishes_not_indexed_from_unreadable(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from arch_indexer.indexer import _collect_unit_unread
    from arch_indexer.plugins.base import IndexResult

    ok_file = tmp_path / "ok.py"
    ok_file.write_text("def ok():\n    return 1\n", encoding="utf-8")
    skipped_file = tmp_path / "skipped.py"
    skipped_file.write_text("def skipped():\n    return 2\n", encoding="utf-8")
    locked_file = tmp_path / "locked.py"
    locked_file.write_text("def locked():\n    return 3\n", encoding="utf-8")
    locked_file.chmod(0o000)
    try:
        plan = SimpleNamespace(
            path_by_rel={"ok.py": ok_file, "skipped.py": skipped_file, "locked.py": locked_file},
            tier2_definitions=None,
        )
        res = IndexResult(
            unit_id="python:root",
            tier="tier2",
            success=True,
            files=[{"path": "ok.py"}],
        )
        unread_out: list[dict[str, Any]] = []
        _collect_unit_unread(plan, {"ok.py", "skipped.py", "locked.py"}, res, unread_out)  # type: ignore[arg-type]
        assert unread_out == [
            {"file": "locked.py", "check": "index", "reason": "unreadable"},
            {"file": "skipped.py", "check": "index", "reason": "not_indexed"},
        ]
    finally:
        locked_file.chmod(0o644)
