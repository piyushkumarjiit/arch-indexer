# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for default vendor/ exclusion, minified JS guard, and JS detection."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer import indexer
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.rule_engine import ScopeOptions
from arch_indexer.core.toolchain import _languages_from_files, detect_repo_files
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _indexed_paths(db_path: Path) -> set[str]:
    with sqlite3.connect(db_path) as conn:
        return {row[0] for row in conn.execute("SELECT path FROM files").fetchall()}


def test_vendor_excluded_by_default_and_re_included_via_scope(tmp_path: Path, capsys) -> None:
    """vendor/ is excluded by default with a stderr notice, and [scope] include_globs opts it in."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "assets" / "vendor").mkdir(parents=True)
    (repo / "src" / "app.js").write_text(
        "export function runApp() { return 1; }\n", encoding="utf-8"
    )
    (repo / "assets" / "vendor" / "lib.js").write_text(
        "export function vendorHelper() { return 2; }\n", encoding="utf-8"
    )
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)

    indexer.run_index(repo, force_full=True, offline=True, cache_dir=cache)
    err = capsys.readouterr().err
    indexed = _indexed_paths(paths.index_db)
    assert "src/app.js" in indexed
    assert "assets/vendor/lib.js" not in indexed
    assert "excluded 1 file(s) under vendor/" in err
    assert "[scope] include_globs" in err

    # Opt vendor/ back in via .arch-indexer.toml
    (repo / ".arch-indexer.toml").write_text(
        '[scope]\ninclude_globs = ["**/vendor/**"]\n', encoding="utf-8"
    )
    indexer.run_index(repo, force_full=True, offline=True, cache_dir=cache)
    indexed_after = _indexed_paths(paths.index_db)
    assert "assets/vendor/lib.js" in indexed_after


def test_minified_guard_skips_bundles_and_keeps_normal_large_modules(
    tmp_path: Path, capsys
) -> None:
    """Minified/bundled JS files are skipped at discovery; normal large JS modules are indexed."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)

    # Normal small file
    (repo / "src" / "app.js").write_text("export const ok = 1;\n", encoding="utf-8")

    # Positive 1: *.bundled.js and *.min.mjs
    (repo / "src" / "foo.bundled.js").write_text("export const b = 1;\n", encoding="utf-8")
    (repo / "src" / "foo.min.mjs").write_text("export const m = 1;\n", encoding="utf-8")

    # Positive 2: unnamed 100 KB single-line bundle (max_line > 5_000, size > 32 KB)
    (repo / "src" / "bundle.js").write_text(
        "var x = '" + ("a" * 100_000) + "';\n", encoding="utf-8"
    )

    # Positive 3: 300 KB multi-line file with avg_line ~ 240 (> 262_144 and avg > 200)
    line_240 = "const a = '" + ("z" * 227) + "';\n"  # 240 bytes per line
    (repo / "src" / "chunk.js").write_text(line_240 * 1300, encoding="utf-8")

    # Negative 1: ~180 KB hand-written module (avg line ~76, max line ~1140)
    normal_line = "const item = 'hello world'; // normal hand-written code line padding\n"  # ~70B
    long_but_ok = "const table = '" + ("x" * 1120) + "';\n"  # 1137B <= 5000
    (repo / "src" / "health.mjs").write_text(long_but_ok + (normal_line * 2500), encoding="utf-8")

    # Negative 2: 300 KB generated file with normal 60-char lines
    short_line = "export const k = '123456789012345678901234567890123456789';\n"  # 60B
    (repo / "src" / "generated_ok.js").write_text(short_line * 5200, encoding="utf-8")

    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)

    indexer.run_index(repo, force_full=True, offline=True, cache_dir=cache)
    err = capsys.readouterr().err
    indexed = _indexed_paths(paths.index_db)

    assert "src/app.js" in indexed
    assert "src/health.mjs" in indexed
    assert "src/generated_ok.js" in indexed

    assert "src/foo.bundled.js" not in indexed
    assert "src/foo.min.mjs" not in indexed
    assert "src/bundle.js" not in indexed
    assert "src/chunk.js" not in indexed

    assert "skipped 4 minified/bundled JS/TS file(s):" in err
    assert "src/bundle.js" in err


def test_incremental_idempotency_with_skipped_minified_file(tmp_path: Path, monkeypatch) -> None:
    """Skipping a minified file at discovery must keep cold + incremental runs 100% idempotent."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.js").write_text(
        "export function main() { return 42; }\n", encoding="utf-8"
    )
    (repo / "src" / "lib.min.js").write_text("function x(){return 1}\n", encoding="utf-8")

    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)

    recorded_actions: list[list[tuple[str, str]]] = []
    orig_build_unit_plans = indexer._build_unit_plans

    def _spy_build_unit_plans(*args, **kwargs):
        plans = orig_build_unit_plans(*args, **kwargs)
        recorded_actions.append([(p.unit.unit_id, p.action) for p in plans])
        return plans

    monkeypatch.setattr(indexer, "_build_unit_plans", _spy_build_unit_plans)

    indexer.run_index(repo, force_full=True, offline=True, cache_dir=cache)
    indexer.run_index(repo, force_full=False, offline=True, cache_dir=cache)

    delta = json.loads(paths.index_delta_json.read_text(encoding="utf-8"))
    assert delta["counts"] == {
        "added_files": 0,
        "modified_files": 0,
        "deleted_files": 0,
        "added_symbols": 0,
        "modified_symbols": 0,
        "moved_symbols": 0,
        "deleted_symbols": 0,
    }
    non_skipped = [(uid, act) for uid, act in recorded_actions[-1] if act != "skip"]
    assert non_skipped == []


def test_out_of_unit_parse_guard_skips_minified_imports_and_reexports(
    tmp_path: Path, monkeypatch
) -> None:
    """Out-of-unit singleton and barrel re-export scans must not parse minified targets."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.js").write_text(
        "import { a } from './lib.min.js';\n"
        "import { b } from './barrel.min.js';\n"
        "import { helper } from './sibling.js';\n"
        "export function appFn() { return a + b + helper(); }\n",
        encoding="utf-8",
    )
    (repo / "src" / "lib.min.js").write_text("export const a = 1;\n", encoding="utf-8")
    (repo / "src" / "barrel.min.js").write_text(
        "export { b } from './real.js';\n", encoding="utf-8"
    )
    (repo / "src" / "real.js").write_text("export const b = 2;\n", encoding="utf-8")
    (repo / "src" / "sibling.js").write_text(
        "export function helper() { return 3; }\n", encoding="utf-8"
    )

    parsed_rel_paths: list[str] = []
    orig_get_parser = TypeScriptPlugin._get_parser_for_path

    def _spy_get_parser(self, rel_path: str):
        parsed_rel_paths.append(rel_path)
        return orig_get_parser(self, rel_path)

    monkeypatch.setattr(TypeScriptPlugin, "_get_parser_for_path", _spy_get_parser)

    unit = IndexUnit(
        unit_id="ts:app",
        name="app",
        language="typescript",
        root_dir=repo,
        files=[repo / "src" / "app.js"],
    )
    symbol_context = {
        "fqnames": {"typescript": {"src.real.b"}},
        "names": {"typescript": {}},
        "files": {
            "src/app.js",
            "src/lib.min.js",
            "src/barrel.min.js",
            "src/real.js",
            "src/sibling.js",
        },
    }
    TypeScriptPlugin().index_unit_tier2(unit, symbol_context=symbol_context)

    assert "src/app.js" in parsed_rel_paths
    assert "src/sibling.js" in parsed_rel_paths
    assert "src/lib.min.js" not in parsed_rel_paths
    assert "src/barrel.min.js" not in parsed_rel_paths


def test_out_of_unit_parse_guard_respects_scope_include_globs(
    tmp_path: Path, monkeypatch
) -> None:
    """Out-of-unit singleton and barrel scans must respect [scope] include_globs."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "vendor").mkdir(parents=True)
    (repo / "src" / "app.js").write_text(
        "import { vendorFn } from '../vendor/lib.js';\n"
        "export function appFn() { return vendorFn(); }\n",
        encoding="utf-8",
    )
    (repo / "vendor" / "lib.js").write_text(
        "export function vendorFn() { return 1; }\n", encoding="utf-8"
    )

    parsed_rel_paths: list[str] = []
    orig_get_parser = TypeScriptPlugin._get_parser_for_path

    def _spy_get_parser(self, rel_path: str):
        parsed_rel_paths.append(rel_path)
        return orig_get_parser(self, rel_path)

    monkeypatch.setattr(TypeScriptPlugin, "_get_parser_for_path", _spy_get_parser)

    unit = IndexUnit(
        unit_id="ts:app",
        name="app",
        language="typescript",
        root_dir=repo,
        files=[repo / "src" / "app.js"],
    )
    base_context = {
        "fqnames": {"typescript": set()},
        "names": {"typescript": {}},
        "files": {"src/app.js", "vendor/lib.js"},
    }

    TypeScriptPlugin().index_unit_tier2(unit, symbol_context=dict(base_context))
    assert "vendor/lib.js" not in parsed_rel_paths

    parsed_rel_paths.clear()
    TypeScriptPlugin().index_unit_tier2(
        unit,
        symbol_context={
            **base_context,
            "scope_options": ScopeOptions(include_globs=("**/vendor/**",)),
        },
    )
    assert "vendor/lib.js" in parsed_rel_paths


def test_detect_repo_files_and_languages_from_files_js_vs_ts(tmp_path: Path) -> None:
    """JS files are counted under typescript, but only TS/package.json/tsconfig activates it."""
    # (a) JS-only repo with package.json + .mjs/.cjs/.js activates typescript
    js_repo = tmp_path / "js_repo"
    (js_repo / "src").mkdir(parents=True)
    (js_repo / "vendor").mkdir(parents=True)
    (js_repo / "package.json").write_text('{"name": "js-app"}\n', encoding="utf-8")
    (js_repo / "src" / "a.mjs").write_text("export const a = 1;\n", encoding="utf-8")
    (js_repo / "src" / "b.cjs").write_text("module.exports = {};\n", encoding="utf-8")
    (js_repo / "src" / "c.js").write_text("export const c = 3;\n", encoding="utf-8")
    (js_repo / "vendor" / "v.js").write_text("var v = 1;\n", encoding="utf-8")

    js_matched = detect_repo_files(js_repo)
    assert sorted(js_matched["typescript"]) == [
        "package.json",
        "src/a.mjs",
        "src/b.cjs",
        "src/c.js",
    ]
    assert "vendor/v.js" not in js_matched["typescript"]
    assert "typescript" in _languages_from_files(js_matched)

    # (b) Python repo with stray static/app.js counts it in matched["typescript"]
    #     but does NOT activate "typescript" in _languages_from_files()
    py_repo = tmp_path / "py_repo"
    (py_repo / "static").mkdir(parents=True)
    (py_repo / "app.py").write_text("def main(): pass\n", encoding="utf-8")
    (py_repo / "static" / "app.js").write_text("console.log('hi');\n", encoding="utf-8")

    py_matched = detect_repo_files(py_repo)
    assert py_matched["python"] == ["app.py"]
    assert py_matched["typescript"] == ["static/app.js"]
    assert _languages_from_files(py_matched) == ["python", "infra"]
