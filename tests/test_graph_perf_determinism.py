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
        ("sqlalchemy.create_engine", "pypi", ("datastore", "sql", "sqlalchemy")),
        ("github.com/gin-gonic/gin", "go", None),
        ("axios.get", "npm", ("sink", "http_api", "http")),
        ("java.sql.DriverManager.getConnection", "maven", ("datastore", "sql", "jdbc")),
        ("fmt.Println", "go", None),
        ("reqwest::Client::get", "cargo", ("sink", "http_api", "http")),
        ("System.Net.Http.HttpClient", "nuget", ("sink", "http_api", "http")),
    ]
    for token, eco, expected in samples:
        hit = idx.classify_token_rule(token, ecosystem=eco)
        if expected is None:
            assert hit is None, (token, eco, hit)
        else:
            assert hit is not None and hit[:3] == expected, (token, eco, hit)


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
    fake_stripe_key = "sk_" + "live_" + "x" * 16
    stripe_hits = find_secrets(f'const stripeKey = "{fake_stripe_key}";\n')
    assert len(stripe_hits) == 1
    assert stripe_hits[0]["kind"] == "openai_or_stripe_key"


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


def test_unchanged_fastpath_invalidation_and_doc_state_persistence(tmp_path: Path) -> None:
    from arch_indexer.checks.citations import CANONICAL_DOCS
    from arch_indexer.config import RepoCachePaths
    from arch_indexer.store import IndexStore

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8"
    )
    docs = repo / "docs"
    cache = tmp_path / "cache"
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)

    assert (
        run_index(repo, offline=True, cache_dir=cache, docs_dir="docs", viewer="none")
        == EXIT_DELTA_DETECTED
    )
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        fp_initial = store.get_meta("run_inputs_fingerprint")
    assert fp_initial

    # Removing arch/overview.json must invalidate the fast path and regenerate it
    (docs / "arch" / "overview.json").unlink()
    assert run_index(repo, offline=True, cache_dir=cache, docs_dir="docs", viewer="none") in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )
    assert (docs / "arch" / "overview.json").is_file()

    # Changing module_depth must invalidate the fast path and update the stored fingerprint
    assert run_index(
        repo,
        offline=True,
        cache_dir=cache,
        docs_dir="docs",
        viewer="none",
        module_depth=1,
    ) in (EXIT_OK, EXIT_DELTA_DETECTED)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        fp_depth1 = store.get_meta("run_inputs_fingerprint")
    assert fp_depth1 and fp_depth1 != fp_initial

    # Adding and deleting .arch-indexer.toml must invalidate the fast path
    cfg = repo / ".arch-indexer.toml"
    cfg.write_text("[scope]\nexclude_globs = ['app/ignored.py']\n", encoding="utf-8")
    assert run_index(repo, offline=True, cache_dir=cache, docs_dir="docs", viewer="none") in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        fp_cfg = store.get_meta("run_inputs_fingerprint")
    assert fp_cfg and fp_cfg != fp_initial

    cfg.unlink()
    assert run_index(repo, offline=True, cache_dir=cache, docs_dir="docs", viewer="none") in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        fp_after_unlink = store.get_meta("run_inputs_fingerprint")
    assert fp_after_unlink == fp_initial

    # Doc-only edit persists updated diagram_hashes/module_sections to state.json
    doc_name = CANONICAL_DOCS[0]
    arch_md = docs / doc_name
    arch_md.write_text(
        "# Architecture\n\n## System Overview\n\n"
        "<!-- AUTO-DIAGRAM:sys:START -->\n```mermaid\ngraph TD\n  A-->B\n```\n"
        "<!-- AUTO-DIAGRAM:sys:END -->\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, cache_dir=cache, docs_dir="docs", viewer="none")
    state_after_doc = json.loads(cache_paths.state_json.read_text(encoding="utf-8"))
    diagram_hashes = state_after_doc.get("diagram_hashes", {})
    assert any(doc_name in k for k in diagram_hashes), diagram_hashes


def test_caller_index_matches_linear_scan_nested_spans() -> None:
    symbols = [
        {
            "fqname": "mod.Outer",
            "kind": "class",
            "file_path": "app.py",
            "start_line": 1,
            "end_line": 100,
        },
        {
            "fqname": "mod.Outer.outer_fn",
            "kind": "method",
            "file_path": "app.py",
            "start_line": 5,
            "end_line": 60,
        },
        {
            "fqname": "mod.Outer.outer_fn.inner_fn",
            "kind": "function",
            "file_path": "app.py",
            "start_line": 15,
            "end_line": 25,
        },
        {
            "fqname": "mod.top_fn",
            "kind": "function",
            "file_path": "app.py",
            "start_line": 70,
            "end_line": 85,
        },
    ]
    synths = [
        {
            "fqname": "mod.<module>",
            "kind": "module",
            "file_path": "app.py",
            "start_line": 1,
            "end_line": 120,
        }
    ]
    indexed = build_caller_index(symbols, synths)
    plain = dict(indexed)
    expected_oracle = {
        3: "mod.Outer",
        10: "mod.Outer.outer_fn",
        20: "mod.Outer.outer_fn.inner_fn",
        40: "mod.Outer.outer_fn",
        75: "mod.top_fn",
        110: "mod.<module>",
        122: None,
    }
    for ln, exp_fq in expected_oracle.items():
        got = resolve_enclosing_symbol(indexed, "app.py", ln)
        assert (got["fqname"] if got else None) == exp_fq, ln
    for ln in range(1, 125):
        got = resolve_enclosing_symbol(indexed, "app.py", ln)
        exp = resolve_enclosing_symbol(plain, "app.py", ln)
        assert (got["fqname"] if got else None) == (exp["fqname"] if exp else None), ln
