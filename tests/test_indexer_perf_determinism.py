"""Determinism, SQLite batching, and persist-profile tests for IndexStore and run_index."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import EXIT_DELTA_DETECTED, run_index


def _make_sample_repo(repo: Path) -> None:
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "service.py").write_text(
        "def fetch_user(uid: str) -> dict:\n    return {'id': uid}\n",
        encoding="utf-8",
    )
    (repo / "app" / "routes.py").write_text(
        "from fastapi import FastAPI\n"
        "from app.service import fetch_user\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/users/{uid}')\n"
        "def get_user(uid: str):\n"
        "    return fetch_user(uid)\n",
        encoding="utf-8",
    )
    (repo / "web").mkdir(parents=True)
    (repo / "web" / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    (repo / "web" / "client.ts").write_text(
        "export async function loadUser(id: string) {\n  return fetch(`/users/${id}`);\n}\n",
        encoding="utf-8",
    )


def test_store_batch_commits_and_rolls_back(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    with IndexStore(db_path) as store:
        with store.batch():
            store.set_meta("k1", "v1")
            with store.batch():
                store.set_meta("k2", "v2")
        assert store.get_meta("k1") == "v1"
        assert store.get_meta("k2") == "v2"

        with pytest.raises(RuntimeError, match="boom"), store.batch():
            store.set_meta("k3", "v3")
            raise RuntimeError("boom")
        assert store.get_meta("k3") is None

        rows = store.query_dicts(
            "SELECT key, value FROM meta WHERE key IN ('k1', 'k2') ORDER BY key"
        )
        assert rows == [{"key": "k1", "value": "v1"}, {"key": "k2", "value": "v2"}]

    # Reopen read-only after WAL checkpoint on close
    with IndexStore(db_path, read_only=True) as ro_store:
        assert ro_store.get_meta("k1") == "v1"


def test_run_index_persist_profile_and_byte_identical_determinism(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _make_sample_repo(repo)
    cache_a = tmp_path / "cache_a"
    cache_b = tmp_path / "cache_b"
    docs_a = tmp_path / "docs_a"
    docs_b = tmp_path / "docs_b"

    rc_a = run_index(
        repo, offline=True, force_full=True, cache_dir=cache_a, docs_dir=str(docs_a), viewer="none"
    )
    assert rc_a == EXIT_DELTA_DETECTED

    rc_noop = run_index(
        repo, offline=True, force_full=False, cache_dir=cache_a, docs_dir=str(docs_a), viewer="none"
    )
    assert rc_noop in (0, EXIT_DELTA_DETECTED)
    paths_a = RepoCachePaths.from_repo(repo, cache_dir_override=cache_a)
    delta_noop = json.loads(paths_a.index_delta_json.read_text(encoding="utf-8"))
    assert delta_noop["added_files"] == []
    assert delta_noop["modified_files"] == []
    assert delta_noop["deleted_files"] == []

    # Edit equivalence: modify a file, run incremental, compare graph.json against fresh full
    (repo / "app" / "service.py").write_text(
        "def fetch_user(uid: str) -> dict:\n    return {'id': uid, 'v': 2}\n",
        encoding="utf-8",
    )
    rc_inc = run_index(
        repo, offline=True, force_full=False, cache_dir=cache_a, docs_dir=str(docs_a), viewer="none"
    )
    assert rc_inc == EXIT_DELTA_DETECTED

    rc_full = run_index(
        repo, offline=True, force_full=True, cache_dir=cache_b, docs_dir=str(docs_b), viewer="none"
    )
    assert rc_full == EXIT_DELTA_DETECTED

    assert (docs_a / "graph.json").read_text(encoding="utf-8") == (docs_b / "graph.json").read_text(
        encoding="utf-8"
    )

    paths_b = RepoCachePaths.from_repo(repo, cache_dir_override=cache_b)
    with IndexStore(paths_b.index_db, read_only=True) as store:
        raw_profile = store.get_meta("persist_profile_json")
    assert raw_profile is not None
    profile = json.loads(raw_profile)
    expected_keys = {
        "tier2_extract_sec",
        "purge_sec",
        "upsert_sec",
        "rules_load_sec",
        "rules_eval_sec",
        "route_sources_sec",
        "call_edges_sec",
        "graph_sec",
        "bundle_sec",
    }
    assert set(profile.keys()) == expected_keys
    assert all(isinstance(v, (int, float)) and v >= 0.0 for v in profile.values())
    master_b = json.loads(paths_b.master_index_json.read_text(encoding="utf-8"))
    assert master_b["persist_profile"] == profile
