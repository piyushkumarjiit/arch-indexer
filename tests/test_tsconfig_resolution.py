# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Tier-2 tsconfig*.json baseUrl/paths/extends/references & JSONC resolution."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer import indexer
from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths


def _build_and_index(tmp_path: Path, files: dict[str, str]) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    for rel, content in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    indexer.run_index(repo, force_full=True, offline=True, cache_dir=cache)
    return repo, cache, paths.index_db


def _q(db: Path, sql: str, *params: str) -> list[str]:
    with sqlite3.connect(db) as conn:
        return [r[0] for r in conn.execute(sql, params).fetchall()]


def _import_refs(db: Path, rel_path: str) -> list[str]:
    return _q(
        db,
        "SELECT symbol_fqname FROM \"references\" WHERE file_path = ? AND ref_kind = 'import'",
        rel_path,
    )


def test_tsconfig_baseurl_paths_clears_dead_modules_and_external_import_facts(
    tmp_path: Path, capsys
) -> None:
    """@/components/Button resolves in-repo, clears dead_modules, and emits 0 external facts."""
    repo, cache, db = _build_and_index(
        tmp_path,
        {
            "frontend/index.html": ('<script type="module" src="/src/main.tsx"></script>\n'),
            "frontend/tsconfig.json": json.dumps(
                {"compilerOptions": {"baseUrl": "./src", "paths": {"@/*": ["./*"]}}}
            ),
            "frontend/src/components/Button.tsx": "export function Button() { return null; }\n",
            "frontend/src/main.tsx": (
                "import { Button } from '@/components/Button';\n"
                "import { useState } from 'react';\n"
                "export function App() { return Button(); }\n"
            ),
        },
    )
    assert "frontend.src.components.Button.Button" in _import_refs(db, "frontend/src/main.tsx")
    assert (
        _q(db, "SELECT name_text FROM facts WHERE kind = 'import' AND name_text LIKE '@/%'") == []
    )
    unresolved = _q(
        db, "SELECT raw_symbol FROM unresolved_refs WHERE file_path = ?", "frontend/src/main.tsx"
    )
    assert "react" in unresolved and "@/components/Button" not in unresolved

    capsys.readouterr()
    main(["check-arch", str(repo), "--cache-dir", str(cache), "--format", "json", "--advisory"])
    dead = {m["module_id"] for m in json.loads(capsys.readouterr().out).get("dead_modules", [])}
    assert "mod:frontend.src.components" not in dead
    assert "mod:frontend.src.components.Button" not in dead


def test_tsconfig_extends_and_jsonc_in_tier2(tmp_path: Path) -> None:
    """tsconfig.build.json with // comments extending ./tsconfig.json resolves src/* aliases."""
    _, _, db = _build_and_index(
        tmp_path,
        {
            "libs/react-client/tsconfig.json": (
                '{\n  // JSONC comment\n  "compilerOptions": {\n'
                '    "baseUrl": ".",\n    "paths": { "src/*": ["./src/*"], },\n  },\n}\n'
            ),
            "libs/react-client/tsconfig.build.json": (
                '{\n  // Build config\n  "extends": "./tsconfig.json",\n'
                '  "compilerOptions": { "outDir": "./dist" }\n}\n'
            ),
            "libs/react-client/src/types.ts": (
                "export function makeUser() { return { id: '1' }; }\n"
            ),
            "libs/react-client/src/client.ts": (
                "import { makeUser } from 'src/types';\n"
                "export function run() { return makeUser(); }\n"
            ),
        },
    )
    assert "libs.react-client.src.types.makeUser" in _import_refs(
        db, "libs/react-client/src/client.ts"
    )
    assert (
        _q(db, "SELECT name_text FROM facts WHERE kind = 'import' AND name_text = 'src/types'")
        == []
    )


def test_tsconfig_vite_solution_references_in_tier2(tmp_path: Path) -> None:
    """Solution-style tsconfig.json with files:[] and references -> tsconfig.app.json."""
    _, _, db = _build_and_index(
        tmp_path,
        {
            "web/tsconfig.json": json.dumps(
                {"files": [], "references": [{"path": "./tsconfig.app.json"}]}
            ),
            "web/tsconfig.app.json": json.dumps(
                {"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./src/*"]}}}
            ),
            "web/src/App.tsx": "export function App() { return null; }\n",
            "web/src/main.tsx": (
                "import { App } from '@/App';\nexport function boot() { return App(); }\n"
            ),
        },
    )
    assert "web.src.App.App" in _import_refs(db, "web/src/main.tsx")


def test_tsconfig_dynamic_import_and_barrel_reexport(tmp_path: Path) -> None:
    """Dynamic import('@/pages/Home') and barrel export * from '@/components/ui' resolve in-repo."""
    _, _, db = _build_and_index(
        tmp_path,
        {
            "app/tsconfig.json": json.dumps(
                {"compilerOptions": {"baseUrl": "./src", "paths": {"@/*": ["./*"]}}}
            ),
            "app/src/components/ui/index.ts": "export function Card() { return null; }\n",
            "app/src/components/barrel.ts": "export * from '@/components/ui';\n",
            "app/src/pages/Home.tsx": "export function Home() { return null; }\n",
            "app/src/main.ts": (
                "import { Card } from '@/components/barrel';\n"
                "export async function load() { Card(); return import('@/pages/Home'); }\n"
            ),
        },
    )
    refs = _import_refs(db, "app/src/main.ts")
    assert "app.src.components.ui.Card" in refs and "app.src.pages.Home" in refs


def test_tsconfig_non_matching_bare_imports_stay_external(tmp_path: Path) -> None:
    """Third-party bare imports (react, swr, @chainlit/react-client) stay external."""
    _, _, db = _build_and_index(
        tmp_path,
        {
            "fe/tsconfig.json": json.dumps(
                {"compilerOptions": {"baseUrl": "./src", "paths": {"@/*": ["./*"]}}}
            ),
            "fe/src/index.ts": (
                "import React from 'react';\nimport useSWR from 'swr';\n"
                "import { ChainlitAPI } from '@chainlit/react-client';\n"
                "export const x = [React, useSWR, ChainlitAPI];\n"
            ),
        },
    )
    ext = {"react", "swr", "@chainlit/react-client"}
    assert ext <= set(
        _q(db, "SELECT raw_symbol FROM unresolved_refs WHERE file_path = ?", "fe/src/index.ts")
    )
    assert ext <= set(
        _q(
            db,
            "SELECT name_text FROM facts WHERE kind = 'import' AND file_path = ?",
            "fe/src/index.ts",
        )
    )


def test_strip_jsonc_unit() -> None:
    """strip_jsonc removes //, /* */, and trailing commas while preserving strings."""
    from arch_indexer.core.tsconfig import strip_jsonc

    raw = (
        '{\n  // line comment\n  "url": "https://example.com/a/*b*/c",\n'
        '  "escaped": "quote \\" // not a comment",\n  /* block\n  comment */\n'
        '  "arr": [1, 2,],\n}\n'
    )
    parsed = json.loads(strip_jsonc(raw))
    assert parsed["url"] == "https://example.com/a/*b*/c"
    assert parsed["escaped"] == 'quote " // not a comment'
    assert parsed["arr"] == [1, 2]


def test_tsconfig_resolver_paths_base_semantics_and_cycles(tmp_path: Path) -> None:
    """Inherited baseUrl uses parent; child paths without baseUrl use child dir; cycles stop."""
    from arch_indexer.core.tsconfig import TsConfigResolver

    repo = tmp_path / "repo"
    for d in ("parent/src/shared", "child/local", "cyc"):
        (repo / d).mkdir(parents=True)
    (repo / "parent/tsconfig.base.json").write_text(
        json.dumps(
            {"compilerOptions": {"baseUrl": "./src", "paths": {"@shared/*": ["./shared/*"]}}}
        )
    )
    (repo / "child/tsconfig.json").write_text(
        json.dumps(
            {
                "extends": "../parent/tsconfig.base.json",
                "compilerOptions": {"paths": {"@local/*": ["./local/*"]}},
            }
        )
    )
    (repo / "cyc/tsconfig.a.json").write_text(
        json.dumps({"extends": "./tsconfig.b.json", "references": [{"path": "./tsconfig.b.json"}]})
    )
    (repo / "cyc/tsconfig.b.json").write_text(
        json.dumps({"extends": "./tsconfig.a.json", "references": [{"path": "./tsconfig.a.json"}]})
    )

    known = {"parent/src/shared/util.ts", "parent/src/bare.ts", "child/local/mod.ts"}
    resolver = TsConfigResolver.from_unit_dir(repo / "child", repo)
    assert resolver.resolve("@shared/util", known) == (
        True,
        "parent/src/shared/util.ts",
        "parent.src.shared.util",
    )
    assert resolver.resolve("@local/mod", known) == (True, "child/local/mod.ts", "child.local.mod")
    assert resolver.resolve("bare", known) == (True, "parent/src/bare.ts", "parent.src.bare")
    assert TsConfigResolver.from_unit_dir(repo / "cyc", repo).resolve("x", known) == (False, "", "")


def test_tsconfig_out_of_unit_singleton_incremental_partial_tier2(tmp_path: Path) -> None:
    """Out-of-unit singleton scan on incremental partial_tier2 resolves tsconfig aliases."""
    repo, cache, db = _build_and_index(
        tmp_path,
        {
            "web/tsconfig.json": json.dumps(
                {"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./src/*"]}}}
            ),
            "web/src/api/clientClass.ts": (
                "export class ApiClient {\n  public get() { return 1; }\n}\n"
            ),
            "web/src/api/singleton.ts": (
                "import { ApiClient } from '@/api/clientClass';\n"
                "export const apiClient = new ApiClient();\n"
            ),
            "web/src/features/home.ts": (
                "import { apiClient } from '@/api/singleton';\n"
                "export function load() { return apiClient.get(); }\n"
            ),
        },
    )
    expected_ref = "web.src.api.clientClass.ApiClient.get"
    call_sql = "SELECT symbol_fqname FROM \"references\" WHERE file_path = ? AND ref_kind = 'call'"
    assert expected_ref in _q(db, call_sql, "web/src/features/home.ts")

    (repo / "web/src/features/home.ts").write_text(
        "import { apiClient } from '@/api/singleton';\n"
        "export function load() { return apiClient.get(); }\n"
        "export function reload() { return apiClient.get(); }\n",
        encoding="utf-8",
    )
    indexer.run_index(repo, force_full=False, offline=True, cache_dir=cache)

    assert expected_ref in _q(db, call_sql, "web/src/features/home.ts")
