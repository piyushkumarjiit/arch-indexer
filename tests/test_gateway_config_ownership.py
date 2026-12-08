# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for single-owner precedence of Vite/Next gateway config files."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer import indexer
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.toolchain import detect_repo_files
from arch_indexer.plugins.base import IndexingTier, IndexResult, IndexUnit


def _make_vite_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "frontend" / "tsconfig.json").write_text(
        json.dumps({"compilerOptions": {"target": "ES2020", "module": "ESNext"}}),
        encoding="utf-8",
    )
    (repo / "frontend" / "src" / "App.tsx").write_text(
        "export function App() { return null; }\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "vite.config.ts").write_text(
        """\
import { defineConfig } from "vite";

export default defineConfig({
  server: {
    proxy: {
      "/api": {
        target: "http://localhost:8000",
        changeOrigin: true,
      },
    },
  },
});
""",
        encoding="utf-8",
    )
    return repo


def test_vite_config_single_owner_preserves_infra_artifacts_across_incremental_runs(
    tmp_path: Path, monkeypatch
) -> None:
    """vite.config.ts must stay owned by infra:root across cold + 3 incremental runs."""
    repo = _make_vite_repo(tmp_path)
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)

    recorded_actions: list[list[tuple[str, str]]] = []
    orig_build_unit_plans = indexer._build_unit_plans

    def _spy_build_unit_plans(*args, **kwargs):
        plans = orig_build_unit_plans(*args, **kwargs)
        recorded_actions.append([(p.unit.unit_id, p.action) for p in plans])
        return plans

    monkeypatch.setattr(indexer, "_build_unit_plans", _spy_build_unit_plans)

    for run_idx in range(1, 5):
        indexer.run_index(
            repo,
            force_full=(run_idx == 1),
            offline=True,
            cache_dir=cache,
        )

        with sqlite3.connect(paths.index_db) as conn:
            row = conn.execute(
                "SELECT unit_id FROM files WHERE path = ?",
                ("frontend/vite.config.ts",),
            ).fetchone()
            assert row is not None, f"run {run_idx}: frontend/vite.config.ts missing from files"
            assert row[0] == "infra:root", (
                f"run {run_idx}: expected unit_id 'infra:root', got {row[0]!r}"
            )

            art_count = conn.execute(
                "SELECT COUNT(*) FROM infra_artifacts WHERE file_path = ?",
                ("frontend/vite.config.ts",),
            ).fetchone()[0]
            assert art_count == 1, (
                f"run {run_idx}: expected 1 infra_artifact for frontend/vite.config.ts, "
                f"got {art_count}"
            )

        if run_idx >= 2:
            delta = json.loads(paths.index_delta_json.read_text(encoding="utf-8"))
            assert delta["counts"] == {
                "added_files": 0,
                "modified_files": 0,
                "deleted_files": 0,
                "added_symbols": 0,
                "modified_symbols": 0,
                "moved_symbols": 0,
                "deleted_symbols": 0,
            }, f"run {run_idx}: unexpected delta {delta['counts']}"

            actions = recorded_actions[-1]
            non_skipped = [(uid, act) for uid, act in actions if act != "skip"]
            assert non_skipped == [], (
                f"run {run_idx}: expected all units skipped, got {non_skipped}"
            )


def test_detect_repo_files_excludes_gateway_config_from_typescript(tmp_path: Path) -> None:
    """detect_repo_files counts vite.config.*/next.config.* only in infra, not typescript."""
    repo = tmp_path / "repo"
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "frontend" / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (repo / "frontend" / "vite.config.ts").write_text("export default {};\n", encoding="utf-8")
    (repo / "web" / "next.config.mjs").write_text("export default {};\n", encoding="utf-8")

    matched = detect_repo_files(repo)
    assert "frontend/vite.config.ts" in matched["infra"]
    assert "web/next.config.mjs" in matched["infra"]
    assert "frontend/vite.config.ts" not in matched["typescript"]
    assert "web/next.config.mjs" not in matched["typescript"]
    assert "frontend/src/index.ts" in matched["typescript"]


def test_indexer_dedupes_duplicate_unit_ownership_with_warning(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Duplicate file claims across plugins emit a stderr warning and keep first owner."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    shared = repo / "src" / "shared.ts"
    shared.write_text("export const a = 1;\n", encoding="utf-8")
    only_b = repo / "src" / "only_b.ts"
    only_b.write_text("export const b = 2;\n", encoding="utf-8")
    cache = tmp_path / "cache"

    class _FakePlugin:
        has_tier1_indexer = False

        def __init__(self, name: str, unit_id: str, files: list[Path]) -> None:
            self.name = name
            self._unit_id = unit_id
            self._files = files

        def detect(self, repo_path: Path, chunk_files: int = 100, *, include_tests: bool = False):
            if not self._files:
                return []
            return [
                IndexUnit(
                    unit_id=self._unit_id,
                    name=self._unit_id,
                    language="typescript",
                    root_dir=repo_path,
                    files=list(self._files),
                )
            ]

        def extract_definitions(self, unit: IndexUnit) -> tuple[list[dict], list[dict]]:
            return (
                [
                    {
                        "path": str(f.relative_to(unit.root_dir)),
                        "language": unit.language,
                        "module": "mod:src",
                        "sha256": "0" * 64,
                        "line_count": 1,
                        "tier": IndexingTier.TIER2.value,
                    }
                    for f in unit.files
                ],
                [],
            )

        def prepare_tier1(self, units: list[IndexUnit], limits: dict) -> None:
            return None

        def index_unit_tier1(self, unit: IndexUnit, *args, **kwargs) -> IndexResult:
            return self.index_unit_tier2(unit)

        def index_unit_tier2(self, unit: IndexUnit, *args, **kwargs) -> IndexResult:
            return IndexResult(
                unit_id=unit.unit_id,
                tier=IndexingTier.TIER2,
                success=True,
                files_indexed=list(unit.files),
                files=[
                    {
                        "path": str(f.relative_to(unit.root_dir)),
                        "language": unit.language,
                        "module": "mod:src",
                        "sha256": "0" * 64,
                        "line_count": 1,
                        "tier": IndexingTier.TIER2.value,
                    }
                    for f in unit.files
                ],
            )

    plugin_a = _FakePlugin("fake_a", "fake:a", [shared])
    plugin_b = _FakePlugin("fake_b", "fake:b", [shared, only_b])
    plugin_c = _FakePlugin("fake_c", "fake:c", [shared])

    # Patch plugins list inside indexer.run_index by replacing the plugin classes it instantiates.
    monkeypatch.setattr(indexer, "PythonPlugin", lambda: plugin_a)
    monkeypatch.setattr(indexer, "TypeScriptPlugin", lambda: plugin_b)
    monkeypatch.setattr(indexer, "JavaPlugin", lambda: plugin_c)
    monkeypatch.setattr(indexer, "GoPlugin", lambda: _FakePlugin("fake_d", "fake:d", []))
    monkeypatch.setattr(indexer, "InfraScanner", lambda: _FakePlugin("fake_e", "fake:e", []))

    indexer.run_index(repo, force_full=True, offline=True, cache_dir=cache)

    captured = capsys.readouterr()
    assert (
        "Warning: duplicate unit ownership for src/shared.ts: kept fake:a, dropped from fake:b"
        in captured.err
    )
    assert (
        "Warning: duplicate unit ownership for src/shared.ts: kept fake:a, dropped from fake:c"
        in captured.err
    )

    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with sqlite3.connect(paths.index_db) as conn:
        owner_shared = conn.execute(
            "SELECT unit_id FROM files WHERE path = ?", ("src/shared.ts",)
        ).fetchone()
        owner_b = conn.execute(
            "SELECT unit_id FROM files WHERE path = ?", ("src/only_b.ts",)
        ).fetchone()
        unit_ids = {row[0] for row in conn.execute("SELECT unit_id FROM units").fetchall()}

    assert owner_shared == ("fake:a",)
    assert owner_b == ("fake:b",)
    assert "fake:c" not in unit_ids
