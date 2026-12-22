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


def _load_ci_workflow() -> dict:
    import yaml

    data = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    assert isinstance(data, dict)
    return data


def test_ci_workflow_has_key_guard_and_nightly_job() -> None:
    wf = _load_ci_workflow()
    triggers = wf.get("on", wf.get(True))
    assert {"pull_request", "schedule", "workflow_dispatch"} <= set(triggers)
    jobs = wf["jobs"]
    assert jobs["key-guard"]["if"] == "github.event_name == 'pull_request'"
    nightly_if = jobs["benchmark-nightly"]["if"]
    assert "'schedule'" in nightly_if and "'workflow_dispatch'" in nightly_if
    assert "'pull_request'" not in nightly_if
    dataflow_run = jobs["dataflow"]["steps"][-1]["run"].strip().splitlines()
    assert dataflow_run[-2:] == [
        'grep -q " passed" /tmp/pytest-dataflow.log',
        '! grep -q " skipped" /tmp/pytest-dataflow.log',
    ]


def _run_key_guard(tmp_path: Path, changed_files: list[str]) -> int:
    script = next(
        step["run"] for step in _load_ci_workflow()["jobs"]["key-guard"]["steps"] if "run" in step
    )
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
            cwd=repo,
            check=True,
            capture_output=True,
        )

    git("init", "-q")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    for rel in changed_files:
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("change\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    return subprocess.run(["bash", "-e", "-c", script], cwd=repo, capture_output=True).returncode


def test_key_guard_rejects_src_plus_keys_change(tmp_path: Path) -> None:
    assert _run_key_guard(tmp_path, ["src/pkg/mod.py", "benchmarks/keys/x.json"]) != 0


@pytest.mark.parametrize(
    "changed", [["src/pkg/mod.py"], ["benchmarks/keys/x.json"], ["docs/readme.md"]]
)
def test_key_guard_allows_single_side_change(tmp_path: Path, changed: list[str]) -> None:
    assert _run_key_guard(tmp_path, changed) == 0


def test_exhaustive_boundaries_count_unmatched_emissions_as_fp(tmp_path: Path) -> None:
    key_data = {
        "exhaustive": {"data_stores": True, "external_sinks": False},
        "data_stores": [{"id": "DS-1", "canonical": "redis", "file": "app/api.py", "line": 3}],
        "external_sinks": [{"id": "EXT-1", "canonical": "stripe", "file": "app/api.py"}],
    }
    graph = {
        "files": [{"path": "app/api.py", "module_id": "mod:app/api"}],
        "nodes": [],
        "edges": [
            {"source": "fn:a", "target": "ds:redis", "file": "app/api.py"},
            {"source": "fn:b", "target": "ds:redis", "file": "app/api.py"},
            {"source": "fn:c", "target": "ds:postgres", "file": "app/db.py"},
            {"source": "fn:d", "target": "ds:mongodb", "file": "app/db.py"},
            {"source": "fn:e", "target": "ds:s3", "file": "app/blob.py"},
            {"source": "fn:f", "target": "ds:redis", "file": "app/cache.py"},
            {"source": "fn:g", "target": "ext:stripe", "file": "app/api.py"},
            {"source": "fn:h", "target": "ext:twilio", "file": "app/sms.py"},
        ],
    }
    res = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")
    ds = res["scores"]["data_stores"]
    assert (ds["tp"], ds["fp"], ds["fn"]) == (1, 4, 0)
    assert ds["precision"] == pytest.approx(0.2)
    ext = res["scores"]["external_sinks"]
    assert (ext["tp"], ext["fp"], ext["precision"]) == (1, 0, None)


def test_exhaustive_boundaries_ignore_fileless_graph_records(tmp_path: Path) -> None:
    key_data = {
        "exhaustive": {"data_stores": True, "external_sinks": True},
        "data_stores": [{"id": "DS-1", "canonical": "redis", "file": "app/api.py"}],
        "external_sinks": [{"id": "EXT-1", "canonical": "stripe", "file": "app/api.py"}],
    }
    graph = {
        "files": [{"path": "app/api.py", "module_id": "mod:app/api"}],
        "nodes": [],
        "edges": [
            {"source": "fn:a", "target": "ds:redis", "file": "app/api.py"},
            {"source": "fn:a", "target": "ext:stripe", "file": "app/api.py"},
        ],
        "data_stores": [{"id": "ds:redis", "kind": "cache", "label": "redis", "evidence": []}],
        "external_sinks": [
            {"id": "ext:stripe", "kind": "payments", "label": "stripe", "evidence": []}
        ],
        "unlinked_external_sinks": [
            {"id": "ext:twilio", "kind": "sms", "label": "twilio", "evidence": []}
        ],
    }
    res = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")
    for cat in ("data_stores", "external_sinks"):
        s = res["scores"][cat]
        assert (s["tp"], s["fp"], s["fn"], s["precision"]) == (1, 0, 0, 1.0)


def test_qualified_key_symbol_requires_qualified_suffix() -> None:
    from arch_indexer.bench.reach_bench import _chain_matches_query
    from arch_indexer.bench.score import _symbols_match

    assert not _symbols_match("rg::main", "other::main")
    assert _symbols_match("rg::main", "crates.rg.main")
    assert _symbols_match("main", "rg::main")
    chain = {"edges": [{}], "entrypoint": {"symbol_fqname": "other.main"}}
    assert not _chain_matches_query(chain, "rg::main", 1)
    chain_ok = {"edges": [{}], "entrypoint": {"symbol_fqname": "rg.main"}}
    assert _chain_matches_query(chain_ok, "rg::main", 1)


def test_out_of_scope_emissions_are_neutral(tmp_path: Path) -> None:
    from arch_indexer.bench.score import _score_entrypoints, _score_http_routes

    key_routes = [
        {"method": "GET", "path": "/opt", "note": "default false"},
        {"method": "GET", "path": "/a"},
    ]
    emitted = [
        {"method": "GET", "route_or_trigger": "/opt", "file_path": "app/r.py"},
        {"method": "GET", "route_or_trigger": "/a", "file_path": "app/r.py"},
        {"method": "GET", "route_or_trigger": "/demo", "file_path": "examples/demo.py"},
    ]
    r = _score_http_routes(key_routes, emitted)
    assert (r["tp"], r["fp"], r["fn"]) == (1, 0, 0)

    key_eps = [
        {"kind": "cli", "symbol": "rg::main", "file": "crates/rg/main.rs"},
        {"kind": "cli", "symbol": "demo::main", "file": "examples/demo.rs"},
    ]
    eeps = [
        {"kind": "cli", "symbol_fqname": "rg.main", "file_path": "crates/rg/main.rs"},
        {"kind": "cli", "symbol_fqname": "demo.main", "file_path": "examples/demo.rs"},
        {"kind": "cli", "symbol_fqname": "tool.main", "file_path": "tools/tool.rs"},
    ]
    e = _score_entrypoints(key_eps, eeps)
    assert (e["tp"], e["fp"], e["fn"]) == (1, 1, 0)

    key_data = {
        "exhaustive": {"data_stores": True},
        "data_stores": [
            {"id": "DS-1", "canonical": "redis", "file": "app/api.py"},
            {"id": "DS-2", "canonical": "sqlite", "file": "app/dev.py", "note": "default false"},
        ],
    }
    graph = {
        "files": [],
        "nodes": [],
        "edges": [
            {"source": "fn:a", "target": "ds:redis", "file": "app/api.py"},
            {"source": "fn:b", "target": "ds:sqlite", "file": "app/dev.py"},
            {"source": "fn:c", "target": "ds:postgres", "file": "examples/x.py"},
        ],
    }
    ds = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")["scores"]["data_stores"]
    assert (ds["tp"], ds["fp"], ds["fn"], ds["precision"]) == (1, 0, 0, 1.0)


def test_boundary_records_scored_from_evidence(tmp_path: Path) -> None:
    key_data = {
        "exhaustive": {"data_stores": True, "external_sinks": True},
        "data_stores": [{"id": "DS-1", "canonical": "redis", "file": "app/api.py"}],
        "external_sinks": [{"id": "EXT-1", "canonical": "stripe", "file": "app/billing.py"}],
    }
    graph = {
        "files": [{"path": "app/api.py", "module_id": "mod:app/api"}],
        "nodes": [{"id": "fn:a", "module_id": "mod:app.api.other", "file": "app/api.py"}],
        "edges": [{"source": "fn:a", "target": "ds:redis"}],
        "data_stores": [
            {"id": "ds:redis", "kind": "cache", "label": "redis", "evidence": ["app/api.py:3"]}
        ],
        "external_sinks": [],
        "unlinked_external_sinks": [
            {
                "id": "ext:stripe",
                "kind": "pay",
                "label": "stripe",
                "evidence": ["app/billing.py:10"],
            }
        ],
    }
    scores = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")["scores"]
    for cat in ("data_stores", "external_sinks"):
        s = scores[cat]
        assert (s["tp"], s["fp"], s["fn"], s["precision"]) == (1, 0, 0, 1.0)


def test_go_import_path_keys_match_shorter_emitted_symbols(tmp_path: Path) -> None:
    from arch_indexer.bench.reach_bench import _chain_matches_query
    from arch_indexer.bench.score import _score_http_routes, _symbols_match

    key_routes = [
        {
            "method": "POST",
            "path": "/api/v1/transcribe",
            "handler_symbol": "github.com/usememos/memos/server/api.APIService.Transcribe",
        }
    ]
    emitted = [
        {
            "method": "POST",
            "route_or_trigger": "/api/v1/transcribe",
            "symbol_fqname": "server.api.APIService.Transcribe",
            "file_path": "server/api/transcribe.go",
        }
    ]
    r = _score_http_routes(key_routes, emitted)
    assert (r["tp"], r["fp"], r["fn"]) == (1, 0, 0)

    chain = {"edges": [{}], "entrypoint": {"symbol_fqname": "cmd.memos.main"}}
    assert _chain_matches_query(chain, "main.main", 1)

    assert not _symbols_match("rg::main", "other::main")
    assert not _symbols_match(
        "github.com/usememos/memos/server/api.APIService.Transcribe", "Transcribe"
    )
    assert not _symbols_match("rg::main", "main")


def test_call_wrapped_key_symbols_match_callee_or_argument() -> None:
    from arch_indexer.bench.score import _score_http_routes, _symbols_match

    key = "nativeapi.rx(rest.GetAll)"
    assert _symbols_match(key, "server.nativeapi.rest.GetAll")
    assert _symbols_match(key, "rest.GetAll")
    assert _symbols_match(key, "nativeapi.rx")
    assert not _symbols_match(key, "rest.Delete")
    assert _symbols_match("rx(rest.Get)", "rest.Get")
    assert not _symbols_match("rx(rest.Get)", "rest.Delete")

    r = _score_http_routes(
        [{"method": "GET", "path": "/api/song", "handler_symbol": key}],
        [{"method": "GET", "route_or_trigger": "/api/song", "symbol_fqname": "rest.GetAll"}],
    )
    assert (r["tp"], r["fp"], r["fn"]) == (1, 0, 0)


def test_nextjs_route_group_symbols_are_not_treated_as_calls() -> None:
    from arch_indexer.bench.score import _score_http_routes, _symbols_match

    key = "app.(collect).p.[slug].route.GET"
    assert _symbols_match(key, "src/app/(collect)/p/[slug]/route.GET")
    assert _symbols_match(key, key)
    assert not _symbols_match(key, "x.app")
    assert not _symbols_match(key, "x.collect")
    r = _score_http_routes(
        [{"method": "POST", "path": "/api/send", "handler_symbol": key}],
        [
            {
                "method": "POST",
                "route_or_trigger": "/api/send",
                "symbol_fqname": "src/app/(collect)/p/[slug]/route.GET",
            }
        ],
    )
    assert (r["tp"], r["fp"], r["fn"]) == (1, 0, 0)


def test_management_command_key_kind_matches_emitted_cli() -> None:
    """Benchmark keys label Django commands ``management_command``; the indexer emits ``cli``."""
    from arch_indexer.bench.score import _score_entrypoints

    key_eps = [
        {
            "kind": "management_command",
            "symbol": "hc.api.management.commands.sendalerts.Command.handle",
            "file": "hc/api/management/commands/sendalerts.py",
            "line": 40,
        },
        {"kind": "worker", "symbol": "app.tasks.run", "file": "app/tasks.py", "line": 3},
    ]
    eeps = [
        {
            "kind": "cli",
            "symbol_fqname": "hc.api.management.commands.sendalerts.Command.handle",
            "file_path": "hc/api/management/commands/sendalerts.py",
            "line": 40,
        },
        {"kind": "cli", "symbol_fqname": "app.tasks.run", "file_path": "app/tasks.py", "line": 3},
    ]
    e = _score_entrypoints(key_eps, eeps)
    assert (e["tp"], e["fp"], e["fn"]) == (1, 1, 1)


def test_directory_index_elision_matches_and_preserves_guards() -> None:
    from arch_indexer.bench.score import _score_http_routes, _symbols_match

    # Positive directory-index segment elision (key or emitted)
    assert _symbols_match("routes.api.tasks.index.plugin", "src.routes.api.tasks.plugin")
    assert _symbols_match("routes.api.index.default", "src.routes.api.default")
    assert _symbols_match("src.routes.api.tasks.plugin", "routes.api.tasks.index.plugin")
    assert _symbols_match("pkg.sub.__init__.handler", "pkg.sub.handler")
    assert _symbols_match("http::articles::mod::create", "crate.http.articles.create")

    # Negative guards: 2-segment symbols, leaf index, mismatched parents, empty parent
    assert not _symbols_match("index.plugin", "other.plugin")
    assert not _symbols_match("hc.front.views.index", "hc.front.views.other")
    assert not _symbols_match("routes.api.auth.index.plugin", "src.routes.api.tasks.plugin")
    assert not _symbols_match("index.index.plugin", "other.plugin")
    assert not _symbols_match("rg::main", "other::main")
    assert not _symbols_match("rg::main", "main")

    r = _score_http_routes(
        [
            {"method": "GET", "path": "/api", "handler_symbol": "routes.api.index.default"},
            {
                "method": "POST",
                "path": "/api/tasks",
                "handler_symbol": "routes.api.tasks.index.plugin",
            },
        ],
        [
            {
                "method": "GET",
                "route_or_trigger": "/api",
                "symbol_fqname": "src.routes.api.default",
            },
            {
                "method": "POST",
                "route_or_trigger": "/api/tasks",
                "symbol_fqname": "src.routes.api.tasks.plugin",
            },
        ],
    )
    assert (r["tp"], r["fp"], r["fn"]) == (2, 0, 0)


def test_score_repo_excludes_api_call_from_inbound_entrypoints(tmp_path: Path) -> None:
    """PR-W2-5: outbound api_call rows must not be scored as inbound entrypoint FPs."""
    db_path = tmp_path / "index.db"
    _build_synthetic_db(db_path)
    with IndexStore(db_path) as store:
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "axios",
                    "method": "GET",
                    "route_or_trigger": "/api/status",
                    "file_path": "src/client.js",
                    "line": 10,
                    "symbol_fqname": None,
                },
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "POST",
                    "route_or_trigger": "https://api.example.com/webhook",
                    "file_path": "server/notify.js",
                    "line": 22,
                    "symbol_fqname": None,
                },
            ]
        )

    res = score_repo(
        {"entrypoints": [{"kind": "cli", "symbol": "app.api.cli_main"}]},
        graph={"data_stores": [], "external_sinks": []},
        db_path=db_path,
    )
    assert res["scores"]["entrypoints"] == {
        "tp": 1,
        "fp": 0,
        "fn": 0,
        "recall": 1.0,
        "precision": 1.0,
    }


def test_symbols_match_go_func_literal_suffix() -> None:
    """Go inline handler keys like ``application.server.func1`` match enclosing FQN."""
    from arch_indexer.bench.score import _symbols_match

    assert _symbols_match("application.server.func1", "internal.glance.application.server")
    assert _symbols_match("router.Create.func", "gotify.router.Create")
    # 2-segment negative guard: stripping `.func` leaves a single segment, so never leaf-match.
    assert not _symbols_match("mod.func", "other.mod")
    assert not _symbols_match("mod.func1", "other.mod")
    assert not _symbols_match("other.server.func1", "internal.glance.application.server")


@pytest.mark.parametrize(
    ("label", "emitted_sym", "emitted_file", "key_handler", "key_line"),
    [
        ("module_line", "app.routes.<module>#L42", "src/routes.ts", "<lambda>", 42),
        ("async_iife_line", "src.boot.<async IIFE>#L42", "src/routes.ts", "<anonymous>", 43),
        ("type_method_line", "Sockseek.Program.Main#L42", "src/routes.ts", "MapGet", 45),
        ("mod_line_suffix", "app.jobs#L42@shared", "src/routes.ts", "cronHandler", 42),
        ("block_span", "<block>:src/routes.ts:42:55:get:/users", "", "<inline>", 42),
    ],
)
def test_synthetic_handler_match_all_five_emitter_formats(
    label: str,
    emitted_sym: str,
    emitted_file: str,
    key_handler: str,
    key_line: int,
) -> None:
    """Contract test: all 5 plugin synthetic handler formats match by file+line."""
    from arch_indexer.bench.score import _synthetic_handler_match

    kr = {"handler_symbol": key_handler, "file": "src/routes.ts", "line": key_line}
    er = {"_s": emitted_sym, "file_path": emitted_file}
    assert _synthetic_handler_match(kr, er), f"failed for synthetic format {label}: {emitted_sym}"


def test_synthetic_handler_match_negative_guards() -> None:
    """Synthetic handler matching must respect file, line tolerance, and format bounds."""
    from arch_indexer.bench.score import _synthetic_handler_match

    er = {"_s": "Sockseek.Program.Main#L42", "file_path": "src/Program.cs"}
    # Wrong file
    assert not _synthetic_handler_match(
        {"handler_symbol": "MapGet", "file": "src/Other.cs", "line": 42}, er
    )
    # Outside +/-8 tolerance for named key
    assert not _synthetic_handler_match(
        {"handler_symbol": "MapGet", "file": "src/Program.cs", "line": 55}, er
    )
    # Outside +/-1 tolerance for anonymous key
    assert not _synthetic_handler_match(
        {"handler_symbol": "<lambda>", "file": "src/Program.cs", "line": 45}, er
    )
    # Non-synthetic symbol must not match via _synthetic_handler_match
    assert not _synthetic_handler_match(
        {"handler_symbol": "MapGet", "file": "src/Program.cs", "line": 42},
        {"_s": "Sockseek.Program.Main", "file_path": "src/Program.cs"},
    )
    # Malformed #L without digits must not match
    assert not _synthetic_handler_match(
        {"handler_symbol": "MapGet", "file": "src/Program.cs", "line": 42},
        {"_s": "Sockseek.Program.Main#L", "file_path": "src/Program.cs"},
    )
