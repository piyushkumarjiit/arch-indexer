# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR 5: MCP zero-caller refs cache, pubsub anchoring, and dead_modules hygiene."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.checks.arch import check_arch
from arch_indexer.cli import main
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.graph_rules import classify_token
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _bump_db_mtime(db_path: Path) -> None:
    st = db_path.stat()
    os.utime(db_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def _seed_refs_db(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"

    store = IndexStore(db_path)
    try:
        store.insert_files(
            [
                {
                    "path": "src/svc/ops.py",
                    "language": "python",
                    "module": "mod:svc",
                    "tier": "tier2",
                    "line_count": 40,
                    "sha256": "s1",
                },
                {
                    "path": "src/api/routes.py",
                    "language": "python",
                    "module": "mod:api",
                    "tier": "tier2",
                    "line_count": 40,
                    "sha256": "s2",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.svc.orphan_fn",
                    "name": "orphan_fn",
                    "kind": "function",
                    "file_path": "src/svc/ops.py",
                    "start_line": 5,
                    "end_line": 10,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "b1",
                },
                {
                    "fqname": "app.svc.aliased_op",
                    "name": "aliased_op",
                    "kind": "function",
                    "file_path": "src/svc/ops.py",
                    "start_line": 12,
                    "end_line": 18,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "b2",
                },
                {
                    "fqname": "app.api.caller_fn",
                    "name": "caller_fn",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 1,
                    "end_line": 8,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "b3",
                },
            ]
        )
        refs = [
            {
                "symbol_fqname": f"noise.mod_{i}.helper_{i % 20}",
                "file_path": "src/api/routes.py",
                "line": 20 + (i % 20),
                "col": i % 10,
                "ref_kind": "call",
            }
            for i in range(500)
        ]
        refs.append(
            {
                "symbol_fqname": "svc.aliased_op",
                "file_path": "src/api/routes.py",
                "line": 3,
                "col": 4,
                "ref_kind": "call",
            }
        )
        store.insert_references(refs)
    finally:
        store.close()
    return repo, cache_dir, db_path


def test_mcp_zero_caller_refs_uses_mtime_cached_leaf_map(tmp_path: Path) -> None:
    repo, cache_dir, db_path = _seed_refs_db(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        with patch(
            "arch_indexer.mcp.handlers.build_distinct_ref_fqnames_by_leaf",
            wraps=__import__(
                "arch_indexer.query", fromlist=["build_distinct_ref_fqnames_by_leaf"]
            ).build_distinct_ref_fqnames_by_leaf,
        ) as build_spy:
            r1 = handlers.dispatch("refs", {"symbol": "app.svc.orphan_fn"})
            assert r1["found"] is True
            assert r1["total"] == 0
            assert r1["references"] == []
            assert build_spy.call_count == 1

            # Second zero-caller lookup and receiver-alias lookup reuse cached leaf map.
            r2 = handlers.dispatch("refs", {"symbol": "app.svc.orphan_fn"})
            assert r2["total"] == 0
            r3 = handlers.dispatch("refs", {"symbol": "app.svc.aliased_op"})
            assert r3["found"] is True
            assert r3["total"] == 1
            assert r3["references"][0]["symbol_fqname"] == "svc.aliased_op"
            assert build_spy.call_count == 1

            # Bumping index.db mtime invalidates and rebuilds the cached leaf map.
            _bump_db_mtime(db_path)
            r4 = handlers.dispatch("refs", {"symbol": "app.svc.orphan_fn"})
            assert r4["total"] == 0
            assert build_spy.call_count == 2
    finally:
        handlers.close()


def test_mcp_refs_survives_mid_request_db_mtime_bump(tmp_path: Path) -> None:
    repo, cache_dir, db_path = _seed_refs_db(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    real_builder = __import__(
        "arch_indexer.query", fromlist=["build_distinct_ref_fqnames_by_leaf"]
    ).build_distinct_ref_fqnames_by_leaf

    def _bump_then_build(conn):  # type: ignore[no-untyped-def]
        _bump_db_mtime(db_path)
        return real_builder(conn)

    try:
        with patch(
            "arch_indexer.mcp.handlers.build_distinct_ref_fqnames_by_leaf",
            side_effect=_bump_then_build,
        ):
            res = handlers.dispatch("refs", {"symbol": "app.svc.aliased_op"})
        assert res["found"] is True
        assert res["total"] == 1
        assert res["references"][0]["symbol_fqname"] == "svc.aliased_op"
    finally:
        handlers.close()


def test_pubsub_rule_anchored_to_gcp_and_rejects_redis_pubsub() -> None:
    assert classify_token("redis.pubsub", ecosystem="pypi") == (
        "datastore",
        "cache",
        "redis",
        "Redis",
    )
    assert classify_token("redis.client.Redis.pubsub", ecosystem="pypi") == (
        "datastore",
        "cache",
        "redis",
        "Redis",
    )
    assert classify_token("acme.pubsub", ecosystem="pypi") is None
    assert classify_token("pubsub.connect", ecosystem="pypi") is None

    expected = ("datastore", "queue", "pubsub", "Pub/Sub")
    for token, ecosystem in (
        ("google.cloud.pubsub.PublisherClient", "pypi"),
        ("google.cloud.pubsub_v1.PublisherClient", "pypi"),
        ("@google-cloud/pubsub.PubSub", "npm"),
        ("com.google.cloud.pubsub.v1.Publisher", "maven"),
        ("cloud.google.com/go/pubsub.NewClient", "go"),
    ):
        assert classify_token(token, ecosystem=ecosystem) == expected, (
            f"failed for {token} ({ecosystem})"
        )


def test_dead_modules_exempts_alembic_and_package_json_scripts(tmp_path: Path) -> None:
    repo = tmp_path / "proj"
    cache = tmp_path / "cache"
    (repo / "app").mkdir(parents=True)
    (repo / "migrations" / "versions").mkdir(parents=True)
    (repo / "web" / "scripts").mkdir(parents=True)
    (repo / "pipeline" / "agents").mkdir(parents=True)

    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "main.py").write_text(
        "def run() -> int:\n    return 1\n\nif __name__ == '__main__':\n    run()\n",
        encoding="utf-8",
    )

    (repo / "alembic.ini").write_text(
        "[alembic]\nscript_location = %(here)s/migrations\n",
        encoding="utf-8",
    )
    (repo / "migrations" / "env.py").write_text(
        "def run_migrations_online() -> None:\n    pass\n",
        encoding="utf-8",
    )
    (repo / "migrations" / "versions" / "001_init.py").write_text(
        "def upgrade() -> None:\n    pass\n",
        encoding="utf-8",
    )

    (repo / "web" / "package.json").write_text(
        json.dumps(
            {
                "name": "web",
                "scripts": {"check:dist": "node scripts/check_dist.mjs"},
            }
        ),
        encoding="utf-8",
    )
    (repo / "web" / "scripts" / "check_dist.mjs").write_text(
        "export function checkDist() { return true; }\ncheckDist();\n",
        encoding="utf-8",
    )

    (repo / "pipeline" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pipeline" / "agents" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pipeline" / "agents" / "unused.py").write_text(
        "def dead_helper() -> int:\n    return 42\n",
        encoding="utf-8",
    )

    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    report = check_arch(repo)
    dead_ids = {m["module_id"] for m in report.dead_modules}
    assert dead_ids == {"mod:pipeline"}


@pytest.mark.parametrize(
    "script_location",
    ["backend/db_migrations", "%(here)s/db_migrations", "./db_migrations"],
)
def test_dead_modules_exempts_nested_alembic_script_location(
    tmp_path: Path, script_location: str
) -> None:
    repo = tmp_path / "nested"
    cache = tmp_path / "cache"
    (repo / "app").mkdir(parents=True)
    (repo / "backend" / "db_migrations").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "main.py").write_text(
        "if __name__ == '__main__':\n    print('ok')\n",
        encoding="utf-8",
    )
    if script_location.startswith("backend/"):
        (repo / "alembic.ini").write_text(
            f"[alembic]\nscript_location = {script_location}\n",
            encoding="utf-8",
        )
    else:
        (repo / "backend" / "alembic.ini").write_text(
            f"[alembic]\nscript_location = {script_location}\n",
            encoding="utf-8",
        )
    (repo / "backend" / "db_migrations" / "env.py").write_text(
        "def run_migrations() -> None:\n    pass\n",
        encoding="utf-8",
    )

    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    report = check_arch(repo)
    assert report.dead_modules == []


def test_dead_modules_skips_library_with_only_package_json_scripts(tmp_path: Path) -> None:
    repo = tmp_path / "jslib"
    cache = tmp_path / "cache"
    (repo / "src").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "jslib", "scripts": {"build": "node scripts/build.mjs"}}),
        encoding="utf-8",
    )
    (repo / "scripts" / "build.mjs").write_text("export const ok = true;\n", encoding="utf-8")
    (repo / "src" / "index.ts").write_text("export function libFn() { return 1; }\n", encoding="utf-8")

    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    report = check_arch(repo)
    assert report.dead_modules == []
    assert any("skipping entrypoint-reachability dead-module check" in w for w in report.warnings)
