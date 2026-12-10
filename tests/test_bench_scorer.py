"""Tests for PR-H2 blind-key scorer, in-process reach benchmarker, and CI guard."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.bench.fetch import load_corpus
from arch_indexer.bench.reach_bench import benchmark_reach
from arch_indexer.bench.run import run_benchmark
from arch_indexer.bench.score import normalize_route_path, score_repo, verify_key_sha256
from arch_indexer.core.store import IndexStore
from arch_indexer.reach import query_reach

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_synthetic_db(db_path: Path, *, with_reach_chain: bool = False) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    syms = [
        ("app.api.create_item", 5, 12),
        ("app.api.save_item", 14, 20),
        ("app.api.cli_main", 25, 30),
    ]
    eps = [
        ("http", "create_item", "POST", "/api/v1/items/:userId", 5, "app.api.create_item"),
        ("http", "get_item", "GET", "/items", 2, "app.api.get_item"),
        ("http", "gw_proxy", "GET", "/proxy/v1", 3, "app.api.gw_proxy"),
        ("cli", "cli_main", None, "cli_main", 25, "app.api.cli_main"),
    ]
    with IndexStore(db_path) as store:
        store.insert_files(
            [
                {
                    "path": "app/api.py",
                    "language": "python",
                    "sha256": "abc",
                    "line_count": 40,
                    "module": "app.api",
                    "tier": "tree-sitter",
                    "unit_id": "u1",
                    "ecosystem": "pypi",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": fq,
                    "name": fq.rsplit(".", 1)[-1],
                    "kind": "function",
                    "file_path": "app/api.py",
                    "start_line": s,
                    "end_line": e,
                    "body_sha256": fq,
                }
                for fq, s, e in syms
            ]
        )
        if with_reach_chain:
            store.insert_references(
                [
                    {
                        "symbol_fqname": "app.api.save_item",
                        "file_path": "app/api.py",
                        "line": 8,
                        "col": 4,
                        "ref_kind": "call",
                    }
                ]
            )
        store.insert_entrypoints(
            [
                {
                    "kind": k,
                    "name": n,
                    "method": m,
                    "route_or_trigger": r,
                    "file_path": "app/api.py",
                    "line": ln,
                    "symbol_fqname": fq,
                }
                for k, n, m, r, ln, fq in eps
            ]
        )


def test_full_mounted_path_matching_and_any_method(tmp_path: Path) -> None:
    assert normalize_route_path("/api/v1/items/{id}/") == "/api/v1/items/*"
    assert normalize_route_path("/api/v1/items/:userId") == "/api/v1/items/*"
    db_path = tmp_path / "index.db"
    _build_synthetic_db(db_path)

    key_data = {
        "http_routes": [
            {
                "id": "RT-1",
                "method": "POST",
                "path": "/api/v1/items/{id}/",
                "handler_symbol": "create_item",
            },
            {"id": "RT-2", "method": "GET", "path": "/api/v1/items", "handler_symbol": "get_item"},
            {"id": "RT-3", "method": "ANY", "path": "/proxy/v1", "handler_symbol": "gw_proxy"},
            {"id": "RT-4", "method": "GET", "path": "/opt", "note": "disabled; default false"},
        ],
        "entrypoints": [
            {"id": "EP-1", "kind": "cli", "symbol": "cli_main", "file": "app/api.py", "line": 25},
            {
                "id": "EP-2",
                "kind": "build_script",
                "symbol": "build",
                "file": "build.rs",
                "line": 1,
            },
            {"id": "EP-3", "kind": "cli", "symbol": "ex", "file": "examples/demo.py", "line": 1},
        ],
    }
    res = score_repo(key_data, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path)
    hr = res["scores"]["http_routes"]
    assert (hr["tp"], hr["fn"], hr["fp"]) == (2, 1, 1)
    assert hr["recall"] == pytest.approx(2 / 3, abs=1e-4)
    assert res["scores"]["entrypoints"]["recall"] == 1.0


def test_mechanical_adjudication_and_negative_controls(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _build_synthetic_db(db_path)
    key_data = {
        "exhaustive": {"data_stores": False, "external_sinks": False},
        "data_stores": [
            {"id": "DS-1", "canonical": "azure_blob", "file": "app/api.py", "line": 10}
        ],
        "external_sinks": [
            {"id": "EXT-1", "canonical": "gemini", "file": "app/api.py", "line": 11}
        ],
        "adjudicated": [
            {
                "finding_class": "unprotected_mutating_routes",
                "key": "POST /api/v1/a",
                "verdict": "TP",
            },
            {
                "finding_class": "unprotected_mutating_routes",
                "key": "POST /api/v1/b",
                "verdict": "FP",
            },
        ],
        "negative_controls": [
            {"id": "NC-1", "kind": "not_dead_module", "target": "mod:app.api.routes"},
            {
                "id": "NC-2",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/v1/login",
            },
        ],
    }
    graph = {
        "files": [{"path": "app/api.py", "module_id": "mod:app/api"}],
        "nodes": [],
        "edges": [
            {"source": "fn:a", "target": "ds:azure-blob", "file": "app/api.py"},
            {"source": "fn:a", "target": "ext:google-genai", "file": "app/api.py"},
        ],
    }
    audit_payload = {
        "ai_audit": {
            "unprotected_mutating_routes": [
                {"method": "POST", "route": "/api/v1/a"},
                {"method": "POST", "route": "/api/v1/b"},
            ],
        },
        "dead_modules": [{"module_id": "mod:app/api/routes"}],
    }
    res = score_repo(key_data, graph=graph, db_path=db_path, audit_payload=audit_payload)
    assert res["scores"]["data_stores"]["recall"] == 1.0
    assert res["scores"]["data_stores"]["precision"] is None
    assert res["scores"]["external_sinks"]["recall"] == 1.0
    assert res["scores"]["audit_hygiene"]["precision"] == 0.5
    assert res["unadjudicated_count"] == 1
    assert res["negative_controls"]["failed"] == 1


def test_in_process_reach_timing(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _build_synthetic_db(db_path, with_reach_chain=True)
    queries = [
        {
            "id": "RC-1",
            "target_symbol": "app.api.save_item",
            "expected_entrypoint_path": "/api/v1/items/{id}",
            "min_hops": 1,
        }
    ]
    with patch("arch_indexer.bench.reach_bench.query_reach", wraps=query_reach) as spy:
        res = benchmark_reach(db_path, queries, run_cli=False)
    assert spy.call_count == 4
    assert res["passed"] is True
    assert res["results"][0]["median_ms"] >= 0.0


def test_real_key_checksum_verification_and_mismatch(tmp_path: Path) -> None:
    entry = load_corpus(REPO_ROOT / "benchmarks" / "corpus.toml", repos=["fastify-demo"])[0]
    key_file = REPO_ROOT / entry.key_path
    assert verify_key_sha256(key_file, entry.key_sha256)["slug"] == "fastify-demo"

    tampered = tmp_path / "fastify-demo.json"
    tampered.write_text(key_file.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="key_sha256 mismatch"):
        verify_key_sha256(tampered, entry.key_sha256)

    bare, work = tmp_path / "repo.git", tmp_path / "work"
    work.mkdir()
    for cmd in (["init"], ["config", "user.email", "b@e.com"], ["config", "user.name", "B"]):
        subprocess.run(["git", "-C", str(work), *cmd], check=True, capture_output=True)
    (work / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "a.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True
    )
    sha = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    subprocess.run(
        ["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True
    )

    bad_hash = hashlib.sha256(b"other").hexdigest()
    corpus = tmp_path / "corpus.toml"
    corpus.write_text(
        f'schema_version = "2.1"\n[[repos]]\nslug = "t"\nrepo = "{bare}"\nsha = "{sha}"\n'
        f'track = "core"\nsize_class = "small"\nlanguages = ["python"]\nframework_versions = {{}}\n'
        f'license = "MIT"\nkey_path = "{tampered}"\nkey_sha256 = "{bad_hash}"\n',
        encoding="utf-8",
    )
    payload = run_benchmark(corpus, tmp_path / "scratch", tmp_path / "out.json", timeout_sec=60)
    assert payload["repos"]["t"]["status"] == "FAIL"
    assert "key_sha256 mismatch" in payload["repos"]["t"]["failure_reason"]


def test_ci_workflow_has_key_guard_and_nightly_job() -> None:
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "key-guard:" in ci_text
    assert "benchmark-nightly:" in ci_text
    assert "workflow_dispatch:" in ci_text
    assert "^src/" in ci_text and "^benchmarks/keys/" in ci_text
