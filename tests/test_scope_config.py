from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.cli import EXIT_DELTA_DETECTED, main
from arch_indexer.core.rule_engine import ScopeOptions, load_rule_overrides
from arch_indexer.core.source_scope import (
    filter_rows,
    in_scope,
    is_excluded_by_scope,
    is_test_path,
)
from arch_indexer.graph import load_graph
from arch_indexer.indexer import _scoped_delta
from arch_indexer.storage.state import Delta


def _write_files(repo: Path, files: dict[str, str]) -> Path:
    for rel_path, content in files.items():
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return repo


def _run_offline_index(repo: Path, cache_dir: Path) -> int:
    return main(
        [
            "index",
            "--offline",
            str(repo),
            "--cache-dir",
            str(cache_dir),
            "--docs-dir",
            "docs",
        ]
    )


def test_load_rule_overrides_parses_scope_section(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert load_rule_overrides(repo).scope_options == ScopeOptions()

    (repo / ".arch-indexer.toml").write_text(
        '[scope]\nexclude_globs = ["scripts/**", "tools/*.py"]\n'
        'include_globs = ["scripts/keep.py"]\nexclude_scripts = true\n',
        encoding="utf-8",
    )
    cfg = load_rule_overrides(repo)
    assert cfg.scope_options == ScopeOptions(
        exclude_globs=("scripts/**", "tools/*.py"),
        include_globs=("scripts/keep.py",),
        exclude_scripts=True,
    )


def test_load_rule_overrides_rejects_invalid_scope_section(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    (repo / ".arch-indexer.toml").write_text('[scope]\nexclude_scripts = "yes"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="scope.exclude_scripts"):
        load_rule_overrides(repo)

    (repo / ".arch-indexer.toml").write_text('scope = "bad"\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[scope\] must be a table"):
        load_rule_overrides(repo)


def test_is_excluded_by_scope_and_in_scope_rules() -> None:
    assert is_test_path("e2e/login.spec.ts")
    assert is_test_path("e2e/helper.ts")
    assert is_excluded_by_scope("e2e/login.spec.ts", None)
    assert is_excluded_by_scope("frontend/e2e/helper.ts", None)
    assert not is_excluded_by_scope("scripts/migrate.py", None)
    assert not is_excluded_by_scope("src/app.ts", None)

    scripts_excluded = ScopeOptions(exclude_scripts=True)
    assert is_excluded_by_scope("scripts/migrate.py", scripts_excluded)
    assert is_excluded_by_scope("backend/scripts/seed.py", scripts_excluded)
    assert not in_scope("scripts/migrate.py", include_tests=False, scope_options=scripts_excluded)

    override_opts = ScopeOptions(
        exclude_globs=("scripts/**",),
        include_globs=("scripts/keep.py", "e2e/shared/**"),
    )
    assert is_excluded_by_scope("scripts/sub/migrate.py", override_opts)
    assert not is_excluded_by_scope("scripts/keep.py", override_opts)
    assert in_scope("scripts/keep.py", include_tests=False, scope_options=override_opts)
    assert not is_excluded_by_scope("e2e/shared/client.ts", override_opts)
    assert in_scope("e2e/shared/client.ts", include_tests=False, scope_options=override_opts)

    rows = [
        {"file_path": "src/app.ts"},
        {"file_path": "e2e/login.spec.ts"},
        {"file_path": "scripts/migrate.py"},
        {"file_path": "scripts/keep.py"},
    ]
    kept = filter_rows(rows, include_tests=False, scope_options=override_opts)
    assert [r["file_path"] for r in kept] == ["src/app.ts", "scripts/keep.py"]


def test_index_excludes_e2e_by_default_and_keeps_scripts_without_opt_in(tmp_path: Path) -> None:
    repo = _write_files(
        tmp_path / "repo",
        {
            "src/app.ts": (
                "const app = express();\n"
                "app.get('/health', (req: any, res: any) => res.json({ ok: true }));\n"
            ),
            "e2e/login.spec.ts": (
                "const app = express();\n"
                "app.get('/e2e-only', (req: any, res: any) => res.json({ ok: true }));\n"
                "test('login', async () => { await fetch('/e2e-login'); });\n"
            ),
            "e2e/helper.ts": "export function e2eHelper() { return 1; }\n",
            "scripts/migrate.py": (
                "def run_migration():\n"
                "    return 'done'\n\n"
                "if __name__ == '__main__':\n"
                "    run_migration()\n"
            ),
        },
    )

    assert _run_offline_index(repo, tmp_path / "cache") == EXIT_DELTA_DETECTED
    graph = load_graph(repo / "docs" / "graph.json")
    module_names = {m["name"] for m in graph["modules"]}
    node_files = {n["file"] for n in graph["nodes"] if n.get("file")}

    assert "app" in module_names
    assert "scripts" in module_names
    assert "e2e" not in module_names
    assert not any(f.startswith("e2e/") for f in node_files)


def test_index_respects_scope_exclude_globs_and_exclude_scripts(tmp_path: Path) -> None:
    repo = _write_files(
        tmp_path / "repo_globs",
        {
            ".arch-indexer.toml": '[scope]\nexclude_globs = ["scripts/**"]\n',
            "src/app.ts": (
                "const app = express();\n"
                "app.get('/orders', (req: any, res: any) => res.json([]));\n"
            ),
            "e2e/login.spec.ts": "test('login', async () => { await fetch('/e2e-login'); });\n",
            "scripts/migrate.py": (
                "def run_migration():\n"
                "    return 'done'\n\n"
                "if __name__ == '__main__':\n"
                "    run_migration()\n"
            ),
        },
    )

    assert _run_offline_index(repo, tmp_path / "cache_globs") == EXIT_DELTA_DETECTED
    graph = load_graph(repo / "docs" / "graph.json")
    assert {m["name"] for m in graph["modules"]} == {"app"}
    node_files = {n["file"] for n in graph["nodes"] if n.get("file")}
    assert node_files == {"src/app.ts"}

    repo_scripts = _write_files(
        tmp_path / "repo_scripts",
        {
            ".arch-indexer.toml": "[scope]\nexclude_scripts = true\n",
            "src/app.ts": (
                "const app = express();\n"
                "app.get('/orders', (req: any, res: any) => res.json([]));\n"
            ),
            "scripts/migrate.py": (
                "def run_migration():\n"
                "    return 'done'\n\n"
                "if __name__ == '__main__':\n"
                "    run_migration()\n"
            ),
        },
    )
    assert _run_offline_index(repo_scripts, tmp_path / "cache_scripts") == EXIT_DELTA_DETECTED
    graph_scripts = load_graph(repo_scripts / "docs" / "graph.json")
    assert {m["name"] for m in graph_scripts["modules"]} == {"app"}
    assert {n["file"] for n in graph_scripts["nodes"] if n.get("file")} == {"src/app.ts"}


def test_scope_glob_wildcard_prefix_and_zero_segment_matching() -> None:
    opts = ScopeOptions(
        exclude_globs=(
            "**/scripts/**",
            "packages/*/e2e/**",
            "packages/?/legacy/",
            "packages/[ab]/old/**",
            "tools/**/migrate.py",
        )
    )
    assert is_excluded_by_scope("backend/scripts/seed.py", opts)
    assert is_excluded_by_scope("scripts/seed.py", opts)
    assert is_excluded_by_scope("packages/web/e2e/login.spec.ts", opts)
    assert not is_excluded_by_scope("packages/web/src/app.ts", opts)
    assert is_excluded_by_scope("packages/a/legacy/old.ts", opts)
    assert not is_excluded_by_scope("packages/ab/legacy/old.ts", opts)
    assert is_excluded_by_scope("packages/b/old/mod.ts", opts)
    assert not is_excluded_by_scope("packages/c/old/mod.ts", opts)
    assert is_excluded_by_scope("tools/migrate.py", opts)
    assert is_excluded_by_scope("tools/db/v1/migrate.py", opts)


def test_filter_rows_and_scoped_delta_exclude_e2e_when_include_tests_true() -> None:
    rows = [
        {"file_path": "src/app.py"},
        {"file_path": "tests/test_app.py"},
        {"file_path": "e2e/login.spec.ts"},
    ]
    kept = filter_rows(rows, include_tests=True, scope_options=None)
    assert [r["file_path"] for r in kept] == ["src/app.py", "tests/test_app.py"]

    delta = Delta(
        is_first_run=True,
        added_files=["src/app.py", "tests/test_app.py", "e2e/login.spec.ts"],
        added_symbols=[
            {"file_path": "src/app.py", "fqname": "app.main"},
            {"file_path": "tests/test_app.py", "fqname": "test_app.test_ok"},
            {"file_path": "e2e/login.spec.ts", "fqname": "login.spec.test_login"},
        ],
    )
    scoped = _scoped_delta(delta, include_tests=True, scope_options=None)
    assert scoped.added_files == ["src/app.py", "tests/test_app.py"]
    assert [s["file_path"] for s in scoped.added_symbols] == ["src/app.py", "tests/test_app.py"]


def test_run_index_filters_reloaded_existing_entrypoints_when_new_entries_exist(
    tmp_path: Path,
) -> None:
    repo = _write_files(
        tmp_path / "repo_eps",
        {
            "src/server.js": (
                "const http = require('http');\n"
                "const server = http.createServer((req, res) => {\n"
                "  if (req.url === '/health') { res.end('ok'); }\n"
                "});\n"
                "server.listen(3000);\n"
            ),
            "e2e/login.spec.ts": (
                "const app = express();\n"
                "app.get('/e2e-only', (req: any, res: any) => res.json({ ok: true }));\n"
            ),
        },
    )
    cache_dir = tmp_path / "cache_eps"
    assert _run_offline_index(repo, cache_dir) == EXIT_DELTA_DETECTED

    import sqlite3

    (db_path,) = cache_dir.glob("repos/*/index.db")
    conn = sqlite3.connect(db_path)
    synth_files = {row[0] for row in conn.execute("SELECT file_path FROM synthetic_symbols")}
    conn.close()
    assert not any(fp.startswith("e2e/") for fp in synth_files)


def test_index_propagates_scope_options_to_all_sibling_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _write_files(
        tmp_path / "repo_siblings",
        {
            ".arch-indexer.toml": (
                '[scope]\ninclude_globs = ["e2e/shared/**"]\nexclude_globs = ["scripts/**"]\n'
            ),
            "src/app.ts": (
                "const app = express();\n"
                "app.get('/orders', (req: any, res: any) => res.json([]));\n"
            ),
            "e2e/shared/server.js": (
                "const http = require('http');\n"
                "const server = http.createServer((req, res) => {\n"
                "  if (req.url === '/shared-health') { res.end('ok'); }\n"
                "});\n"
                "server.listen(3001);\n"
            ),
            "e2e/login.spec.ts": (
                "const app = express();\n"
                "app.get('/e2e-hidden', (req: any, res: any) => res.json({ ok: true }));\n"
            ),
            "scripts/migrate.py": "def run_migration():\n    return 'done'\n",
        },
    )
    cache_dir = tmp_path / "cache_siblings"
    capsys.readouterr()
    assert _run_offline_index(repo, cache_dir) == EXIT_DELTA_DETECTED
    stdout = capsys.readouterr().out

    graph = load_graph(repo / "docs" / "graph.json")
    graph_files = {f["path"] for f in graph["files"]}
    assert graph_files == {"src/app.ts", "e2e/shared/server.js"}
    graph_routes = {
        n.get("route") or n.get("label") for n in graph["nodes"] if n.get("kind") == "entrypoint"
    }
    assert any("/shared-health" in str(r) for r in graph_routes)

    overview = json.loads((repo / "docs" / "arch" / "overview.json").read_text(encoding="utf-8"))
    assert {g["path"] for g in overview["groups"]} == {"src", "e2e/shared"}
    assert overview["tier_summary"]["total_files"] == 2
    overview_evidence_files = {
        ev["file"] for part in overview["parts"] for ev in part.get("evidence", [])
    }
    assert "e2e/shared/server.js" in overview_evidence_files
    assert "e2e/login.spec.ts" not in overview_evidence_files
    assert "scripts/migrate.py" not in overview_evidence_files

    (master_path,) = cache_dir.glob("repos/*/master-index.json")
    master_index = json.loads(master_path.read_text(encoding="utf-8"))
    master_files = {fp for mod in master_index["modules"] for fp in mod["files"]}
    assert master_files == {"src/app.ts", "e2e/shared/server.js"}
    assert master_index["summary"]["total_files"] == 2
    assert "Indexed 2 files" in stdout


def test_plan_delta_slices_keep_files_reincluded_by_include_globs(tmp_path: Path) -> None:
    # Spec: [scope].include_globs re-includes paths under the default e2e/ exclusion for
    # every architecture output; plan packets must carry them like graph/master-index do.
    repo = _write_files(
        tmp_path / "repo_plan",
        {
            ".arch-indexer.toml": '[scope]\ninclude_globs = ["e2e/helper.py"]\n',
            "app/service.py": "def run():\n    return 1\n",
            "e2e/helper.py": "def e2e_helper():\n    return 2\n",
            "e2e/other.py": "def e2e_other():\n    return 3\n",
        },
    )
    cache_dir = tmp_path / "cache_plan"
    assert _run_offline_index(repo, cache_dir) == EXIT_DELTA_DETECTED
    assert main(["plan", str(repo), "--cache-dir", str(cache_dir)]) == 0

    (plan_path,) = cache_dir.glob("repos/*/work-plan.json")
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    sliced_files = {
        fp for pkt in plan["packets"] for fp in pkt["delta_slice"]["added_files"]
    }
    sliced_symbol_files = {
        sym["file_path"] for pkt in plan["packets"] for sym in pkt["delta_slice"]["added_symbols"]
    }
    assert sliced_files == {"app/service.py", "e2e/helper.py"}
    assert sliced_symbol_files == {"app/service.py", "e2e/helper.py"}
