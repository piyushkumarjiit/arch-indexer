"""Graph/boundary/scope performance and byte-equivalence determinism tests (S-1b)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from arch_indexer.core.graph_rules import BoundaryRuleIndex
from arch_indexer.core.masking import find_secrets
from arch_indexer.core.source_scope import filter_rows
from arch_indexer.core.toolchain import get_repo_files, repo_files_cache
from arch_indexer.enclosing import build_caller_index, resolve_enclosing_symbol
from arch_indexer.indexer import EXIT_DELTA_DETECTED, EXIT_OK, run_index


def test_boundary_rule_index_ecosystem_buckets_match_unfiltered() -> None:
    idx = BoundaryRuleIndex()
    samples = [
        ("sqlalchemy.create_engine", "pypi"),
        ("github.com/gin-gonic/gin", "go"),
        ("axios.get", "npm"),
        ("java.sql.DriverManager.getConnection", "maven"),
        ("fmt.Println", "go"),
        ("reqwest::Client::get", "cargo"),
        ("System.Net.Http.HttpClient", "nuget"),
    ]
    for token, eco in samples:
        assert idx.classify_token_rule(token, ecosystem=eco) == idx._classify_uncached(token, eco)


def test_enclosing_early_stop_matches_full_scan() -> None:
    symbols = [
        {
            "fqname": f"mod.fn_{i}",
            "kind": "function",
            "file_path": "app.py",
            "start_line": i * 10 + 1,
            "end_line": i * 10 + 8,
            "start_col": 0,
            "end_col": 0,
        }
        for i in range(40)
    ]
    symbols.append(
        {
            "fqname": "mod.Cls",
            "kind": "class",
            "file_path": "app.py",
            "start_line": 1,
            "end_line": 400,
            "start_col": 0,
            "end_col": 0,
        }
    )
    index = build_caller_index(symbols)
    hit = resolve_enclosing_symbol(index, "app.py", 55, 4)
    assert hit is not None and hit["fqname"] == "mod.fn_5"
    cls_hit = resolve_enclosing_symbol(index, "app.py", 59, 4)
    assert cls_hit is not None and cls_hit["fqname"] == "mod.Cls"


def test_filter_rows_repo_files_cache_and_find_secrets_equivalence(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_main.py").write_text("y = 2\n", encoding="utf-8")
    with repo_files_cache():
        first = get_repo_files(tmp_path, include_tests=False)
        second = get_repo_files(tmp_path, include_tests=False)
    assert first == second == ["src/main.py", "tests/test_main.py"]

    rows = [{"file_path": "src/main.py"}, {"file_path": "tests/test_main.py"}] * 5
    assert len(filter_rows(rows, include_tests=False)) == 5
    assert find_secrets("def ok():\n    return 42\n") == []
    assert len(find_secrets('api_key = "supersecretvalue123"\n')) == 1


def test_unchanged_incremental_refresh_fast_and_edit_equivalent(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8"
    )
    cache_inc = tmp_path / "cache_inc"
    cache_full = tmp_path / "cache_full"
    docs_inc = tmp_path / "docs_inc"
    docs_full = tmp_path / "docs_full"

    assert (
        run_index(
            repo,
            offline=True,
            force_full=True,
            cache_dir=cache_inc,
            docs_dir=str(docs_inc),
            viewer="none",
        )
        == EXIT_DELTA_DETECTED
    )
    t0 = time.perf_counter()
    rc_noop = run_index(
        repo,
        offline=True,
        force_full=False,
        cache_dir=cache_inc,
        docs_dir=str(docs_inc),
        viewer="none",
    )
    elapsed = time.perf_counter() - t0
    assert rc_noop in (EXIT_OK, EXIT_DELTA_DETECTED)
    assert elapsed < 1.5

    (repo / "app" / "main.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}'\n", encoding="utf-8"
    )
    assert (
        run_index(
            repo,
            offline=True,
            force_full=False,
            cache_dir=cache_inc,
            docs_dir=str(docs_inc),
            viewer="none",
        )
        == EXIT_DELTA_DETECTED
    )
    assert (
        run_index(
            repo,
            offline=True,
            force_full=True,
            cache_dir=cache_full,
            docs_dir=str(docs_full),
            viewer="none",
        )
        == EXIT_DELTA_DETECTED
    )
    assert json.loads((docs_inc / "graph.json").read_text(encoding="utf-8")) == json.loads(
        (docs_full / "graph.json").read_text(encoding="utf-8")
    )
