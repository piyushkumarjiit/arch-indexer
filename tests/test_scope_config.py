from __future__ import annotations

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
