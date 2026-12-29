"""Tests for cross-unit api_hash incremental re-indexing in Python and TypeScript."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _snapshot_links(db_path: Path) -> dict[str, list[tuple[object, ...]]]:
    with sqlite3.connect(db_path) as conn:
        refs = conn.execute(
            "SELECT symbol_fqname, file_path, line, col, ref_kind, ref_role "
            'FROM "references" ORDER BY file_path, line, col, symbol_fqname, ref_kind'
        ).fetchall()
        rels = conn.execute(
            "SELECT source_fqname, target_fqname, kind, file_path, line, tier "
            "FROM symbol_relations ORDER BY file_path, line, source_fqname, target_fqname, kind"
        ).fetchall()
        unres = conn.execute(
            "SELECT file_path, line, raw_symbol, language, ref_kind, ref_role "
            "FROM unresolved_refs ORDER BY file_path, line, raw_symbol, ref_kind"
        ).fetchall()
    return {"references": refs, "symbol_relations": rels, "unresolved_refs": unres}


def _assert_matches_force_full(repo: Path) -> None:
    cache = RepoCachePaths.from_repo(repo)
    inc_graph = (repo / "docs" / "graph.json").read_bytes()
    inc_links = _snapshot_links(cache.index_db)

    run_index(repo, tier2_only=True, force_full=True)

    full_graph = (repo / "docs" / "graph.json").read_bytes()
    full_links = _snapshot_links(cache.index_db)
    assert inc_links == full_links
    assert inc_graph == full_graph


@pytest.mark.parametrize(
    ("provider_pkg", "caller_pkg"),
    [("pkg_a", "pkg_b"), ("pkg_z", "pkg_a")],
)
@pytest.mark.parametrize(
    "case",
    ["return_type", "attr_type", "base_class", "removed_decl"],
)
def test_python_cross_unit_api_hash_cases(
    tmp_path: Path, provider_pkg: str, caller_pkg: str, case: str
) -> None:
    repo = tmp_path / "repo"
    (repo / provider_pkg).mkdir(parents=True)
    (repo / caller_pkg).mkdir(parents=True)
    (repo / provider_pkg / "__init__.py").write_text("")
    (repo / caller_pkg / "__init__.py").write_text("")

    models = repo / provider_pkg / "models.py"
    caller = repo / caller_pkg / "caller.py"

    if case == "return_type":
        models.write_text(
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "class Beta:\n    def run(self) -> None:\n        pass\n\n"
            "def get_item() -> Alpha:\n    return Alpha()\n"
        )
        caller.write_text(
            f"from {provider_pkg}.models import get_item\n\n"
            "def handle() -> None:\n    item = get_item()\n    item.run()\n"
        )
        edited = (
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "class Beta:\n    def run(self) -> None:\n        pass\n\n"
            "def get_item() -> Beta:\n    return Beta()\n"
        )
    elif case == "attr_type":
        models.write_text(
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "class Beta:\n    def run(self) -> None:\n        pass\n\n"
            "class Box:\n    item: Alpha\n"
        )
        caller.write_text(
            f"from {provider_pkg}.models import Box\n\n"
            "def handle(box: Box) -> None:\n    box.item.run()\n"
        )
        edited = (
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "class Beta:\n    def run(self) -> None:\n        pass\n\n"
            "class Box:\n    item: Beta\n"
        )
    elif case == "base_class":
        models.write_text(
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "class Beta:\n    def run(self) -> None:\n        pass\n\n"
            "class Item(Alpha):\n    pass\n"
        )
        caller.write_text(
            f"from {provider_pkg}.models import Item\n\n"
            "def handle(item: Item) -> None:\n    item.run()\n"
        )
        edited = (
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "class Beta:\n    def run(self) -> None:\n        pass\n\n"
            "class Item(Beta):\n    pass\n"
        )
    else:  # removed_decl
        models.write_text(
            "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
            "def get_item() -> Alpha:\n    return Alpha()\n"
        )
        caller.write_text(
            f"from {provider_pkg}.models import get_item\n\n"
            "def handle() -> None:\n    item = get_item()\n    item.run()\n"
        )
        edited = "class Alpha:\n    def run(self) -> None:\n        pass\n"

    run_index(repo, tier2_only=True)
    models.write_text(edited)
    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


@pytest.mark.parametrize(
    ("provider_pkg", "caller_pkg"),
    [("pkg_a", "pkg_b"), ("pkg_z", "pkg_a")],
)
@pytest.mark.parametrize(
    "case",
    ["return_type", "attr_type", "base_class", "removed_decl"],
)
def test_typescript_cross_unit_api_hash_cases(
    tmp_path: Path, provider_pkg: str, caller_pkg: str, case: str
) -> None:
    repo = tmp_path / "repo"
    (repo / provider_pkg).mkdir(parents=True)
    (repo / caller_pkg).mkdir(parents=True)
    (repo / provider_pkg / "tsconfig.json").write_text("{}")
    (repo / caller_pkg / "tsconfig.json").write_text("{}")

    models = repo / provider_pkg / "models.ts"
    caller = repo / caller_pkg / "caller.ts"

    if case == "return_type":
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export function getItem(): Alpha { return new Alpha(); }\n"
        )
        caller.write_text(
            f'import {{ getItem }} from "../{provider_pkg}/models";\n'
            "export function handle(): void {\n  const item = getItem();\n  item.run();\n}\n"
        )
        edited = (
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export function getItem(): Beta { return new Beta(); }\n"
        )
    elif case == "attr_type":
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export class Box { item!: Alpha; }\n"
        )
        caller.write_text(
            f'import {{ Box }} from "../{provider_pkg}/models";\n'
            "export function handle(box: Box): void {\n  box.item.run();\n}\n"
        )
        edited = (
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export class Box { item!: Beta; }\n"
        )
    elif case == "base_class":
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export class Item extends Alpha {}\n"
        )
        caller.write_text(
            f'import {{ Item }} from "../{provider_pkg}/models";\n'
            "export function handle(item: Item): void {\n  item.run();\n}\n"
        )
        edited = (
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export class Item extends Beta {}\n"
        )
    else:  # removed_decl
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export function getItem(): Alpha { return new Alpha(); }\n"
        )
        caller.write_text(
            f'import {{ getItem }} from "../{provider_pkg}/models";\n'
            "export function handle(): void {\n  const item = getItem();\n  item.run();\n}\n"
        )
        edited = "export class Alpha { run(): void {} }\n"

    run_index(repo, tier2_only=True)
    models.write_text(edited)
    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


@pytest.mark.parametrize(
    ("provider_pkg", "mid_pkg", "caller_pkg"),
    [("pkg_a", "pkg_m", "pkg_z"), ("pkg_z", "pkg_m", "pkg_a")],
)
def test_python_cross_unit_transitive_passthrough(
    tmp_path: Path, provider_pkg: str, mid_pkg: str, caller_pkg: str
) -> None:
    repo = tmp_path / "repo"
    for pkg in (provider_pkg, mid_pkg, caller_pkg):
        (repo / pkg).mkdir(parents=True)
        (repo / pkg / "__init__.py").write_text("")

    models = repo / provider_pkg / "models.py"
    mid = repo / mid_pkg / "mid.py"
    caller = repo / caller_pkg / "caller.py"

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Alpha\n"
    )
    mid.write_text(f"from {provider_pkg}.models import Box\n\nclass Wrapper(Box):\n    pass\n")
    caller.write_text(
        f"from {mid_pkg}.mid import Wrapper\n\ndef handle(w: Wrapper) -> None:\n    w.item.run()\n"
    )

    run_index(repo, tier2_only=True)
    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Beta\n"
    )
    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


@pytest.mark.parametrize(
    ("provider_pkg", "mid_pkg", "caller_pkg"),
    [("pkg_a", "pkg_m", "pkg_z"), ("pkg_z", "pkg_m", "pkg_a")],
)
def test_typescript_cross_unit_transitive_passthrough(
    tmp_path: Path, provider_pkg: str, mid_pkg: str, caller_pkg: str
) -> None:
    repo = tmp_path / "repo"
    for pkg in (provider_pkg, mid_pkg, caller_pkg):
        (repo / pkg).mkdir(parents=True)
        (repo / pkg / "tsconfig.json").write_text("{}")

    models = repo / provider_pkg / "models.ts"
    mid = repo / mid_pkg / "mid.ts"
    caller = repo / caller_pkg / "caller.ts"

    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export class Beta { run(): void {} }\n"
        "export function getItem(): Alpha { return new Alpha(); }\n"
    )
    mid.write_text(
        f'import {{ getItem }} from "../{provider_pkg}/models";\n'
        "export function forwardItem() {\n  return getItem();\n}\n"
    )
    caller.write_text(
        f'import {{ forwardItem }} from "../{mid_pkg}/mid";\n'
        "export function handle(): void {\n  const item = forwardItem();\n  item.run();\n}\n"
    )

    run_index(repo, tier2_only=True)
    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export class Beta { run(): void {} }\n"
        "export function getItem(): Beta { return new Beta(); }\n"
    )
    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


def test_python_body_only_edit_rereads_one_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "__init__.py").write_text("")
    (repo / "pkg_b" / "__init__.py").write_text("")
    models = repo / "pkg_a" / "models.py"
    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "def get_item() -> Alpha:\n    return Alpha()\n"
    )
    (repo / "pkg_b" / "caller.py").write_text(
        "from pkg_a.models import get_item\n\n"
        "def handle() -> None:\n    item = get_item()\n    item.run()\n"
    )
    run_index(repo, tier2_only=True)

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "def get_item() -> Alpha:\n    _x = 1\n    return Alpha()\n"
    )
    reread_files: list[str] = []
    orig_extract = PythonPlugin.extract_definitions

    def spy_extract(self: PythonPlugin, unit: IndexUnit):
        reread_files.extend(f.relative_to(repo).as_posix() for f in unit.files)
        return orig_extract(self, unit)

    with patch.object(PythonPlugin, "extract_definitions", spy_extract):
        run_index(repo, tier2_only=True)

    assert reread_files == ["pkg_a/models.py"]
    _assert_matches_force_full(repo)


def test_typescript_body_only_edit_rereads_one_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "tsconfig.json").write_text("{}")
    (repo / "pkg_b" / "tsconfig.json").write_text("{}")
    models = repo / "pkg_a" / "models.ts"
    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export function getItem(): Alpha { return new Alpha(); }\n"
    )
    (repo / "pkg_b" / "caller.ts").write_text(
        'import { getItem } from "../pkg_a/models";\n'
        "export function handle(): void {\n  const item = getItem();\n  item.run();\n}\n"
    )
    run_index(repo, tier2_only=True)

    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export function getItem(): Alpha {\n  const _x = 1;\n  return new Alpha();\n}\n"
    )
    reread_files: list[str] = []
    orig_extract = TypeScriptPlugin.extract_definitions

    def spy_extract(self: TypeScriptPlugin, unit: IndexUnit):
        reread_files.extend(f.relative_to(repo).as_posix() for f in unit.files)
        return orig_extract(self, unit)

    with patch.object(TypeScriptPlugin, "extract_definitions", spy_extract):
        run_index(repo, tier2_only=True)

    assert reread_files == ["pkg_a/models.ts"]
    _assert_matches_force_full(repo)


def test_missing_api_hash_promotes_cross_unit_importer(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "__init__.py").write_text("")
    (repo / "pkg_b" / "__init__.py").write_text("")
    models = repo / "pkg_a" / "models.py"
    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "def get_item() -> Alpha:\n    return Alpha()\n"
    )
    (repo / "pkg_b" / "caller.py").write_text(
        "from pkg_a.models import get_item\n\n"
        "def handle() -> None:\n    item = get_item()\n    item.run()\n"
    )
    run_index(repo, tier2_only=True)

    cache = RepoCachePaths.from_repo(repo)
    with sqlite3.connect(cache.index_db) as conn:
        conn.execute("UPDATE files SET api_hash = NULL WHERE path = 'pkg_a/models.py'")
        conn.commit()

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "def get_item() -> Alpha:\n    _x = 1\n    return Alpha()\n"
    )
    reread_files: list[str] = []
    orig_extract = PythonPlugin.extract_definitions

    def spy_extract(self: PythonPlugin, unit: IndexUnit):
        reread_files.extend(f.relative_to(repo).as_posix() for f in unit.files)
        return orig_extract(self, unit)

    with patch.object(PythonPlugin, "extract_definitions", spy_extract):
        run_index(repo, tier2_only=True)

    assert sorted(reread_files) == ["pkg_a/models.py", "pkg_b/caller.py"]
    _assert_matches_force_full(repo)


@pytest.mark.parametrize("case", ["type_alias", "default_import", "exported_var"])
def test_typescript_cross_unit_non_symbol_import_promotes_caller(tmp_path: Path, case: str) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "tsconfig.json").write_text("{}")
    (repo / "pkg_b" / "tsconfig.json").write_text("{}")

    models = repo / "pkg_a" / "models.ts"
    caller = repo / "pkg_b" / "caller.ts"

    if case == "type_alias":
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export type Item = Alpha;\n"
        )
        caller.write_text(
            'import { Item } from "../pkg_a/models";\n'
            "export function handle(item: Item): void {\n  item.run();\n}\n"
        )
        edited = (
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export type Item = Beta;\n"
        )
    elif case == "default_import":
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export default function getItem(): Alpha { return new Alpha(); }\n"
        )
        caller.write_text(
            'import fetchItem from "../pkg_a/models";\n'
            "export function handle(): void {\n  const item = fetchItem();\n  item.run();\n}\n"
        )
        edited = (
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export default function getItem(): Beta { return new Beta(); }\n"
        )
    else:  # exported_var
        models.write_text(
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export let currentItem: Alpha;\n"
        )
        caller.write_text(
            'import { currentItem } from "../pkg_a/models";\n'
            "export function handle(): void {\n  currentItem.run();\n}\n"
        )
        edited = (
            "export class Alpha { run(): void {} }\n"
            "export class Beta { run(): void {} }\n"
            "export let currentItem: Beta;\n"
        )

    run_index(repo, tier2_only=True)
    models.write_text(edited)
    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


def test_python_body_edit_on_mid_still_expands_when_promoted_in_later_hop(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    for pkg in ("pkg_a", "pkg_m", "pkg_b"):
        (repo / pkg).mkdir(parents=True)
        (repo / pkg / "__init__.py").write_text("")

    models = repo / "pkg_a" / "models.py"
    bridge = repo / "pkg_m" / "bridge.py"
    mid = repo / "pkg_b" / "mid.py"
    caller = repo / "pkg_b" / "caller.py"

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Alpha\n"
    )
    bridge.write_text("from pkg_a.models import Box\n\nclass BridgeBox(Box):\n    pass\n")
    mid.write_text(
        "from pkg_m.bridge import BridgeBox\n\n"
        "class Wrapper(BridgeBox):\n    def helper(self) -> None:\n        pass\n"
    )
    caller.write_text("from .mid import *\n\ndef handle(w: Wrapper) -> None:\n    w.item.run()\n")

    run_index(repo, tier2_only=True)

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Beta\n"
    )
    mid.write_text(
        "from pkg_m.bridge import BridgeBox\n\n"
        "class Wrapper(BridgeBox):\n    def helper(self) -> None:\n        _x = 1\n"
    )

    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


@pytest.mark.parametrize("full_unit_edit", [False, True])
def test_typescript_same_unit_barrel_promotes_cross_unit_caller(
    tmp_path: Path, full_unit_edit: bool
) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    tsconfig_a = repo / "pkg_a" / "tsconfig.json"
    tsconfig_a.write_text("{}")
    (repo / "pkg_b" / "tsconfig.json").write_text("{}")

    models = repo / "pkg_a" / "models.ts"
    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export class Beta { run(): void {} }\n"
        "export type Item = Alpha;\n"
    )
    (repo / "pkg_a" / "index.ts").write_text('export { Item } from "./models";\n')
    (repo / "pkg_b" / "caller.ts").write_text(
        'import { Item } from "../pkg_a";\n'
        "export function handle(item: Item): void {\n  item.run();\n}\n"
    )

    run_index(repo, tier2_only=True)

    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export class Beta { run(): void {} }\n"
        "export type Item = Beta;\n"
    )
    if full_unit_edit:
        tsconfig_a.write_text('{"compilerOptions": {}}\n')

    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


def test_python_same_unit_star_import_with_body_edit_promotes_cross_unit_caller(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "__init__.py").write_text("")
    (repo / "pkg_b" / "__init__.py").write_text("")

    models = repo / "pkg_a" / "models.py"
    wrapper = repo / "pkg_a" / "wrapper.py"
    caller = repo / "pkg_b" / "caller.py"

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Alpha\n"
    )
    wrapper.write_text("from .models import *\n\ndef helper() -> None:\n    pass\n")
    caller.write_text(
        "from pkg_a.wrapper import Box\n\ndef handle(b: Box) -> None:\n    b.item.run()\n"
    )

    run_index(repo, tier2_only=True)

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Beta\n"
    )
    wrapper.write_text("from .models import *\n\ndef helper() -> None:\n    _x = 1\n")

    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


@pytest.mark.parametrize(
    ("barrel_export", "caller_source"),
    [
        pytest.param(
            'export { Item } from "../pkg_a/models";\n',
            'import { Item } from "../pkg_m";\n'
            "export function handle(item: Item): void {\n  item.run();\n}\n",
            id="named_reexport",
        ),
        pytest.param(
            'export * from "../pkg_a/models";\n',
            'import { Item } from "../pkg_m";\n'
            "export function handle(item: Item): void {\n  item.run();\n}\n",
            id="star_reexport",
        ),
        pytest.param(
            'export { Item } from "../pkg_a/models";\n',
            'import * as m from "../pkg_m";\n'
            "export function handle(item: m.Item): void {\n  item.run();\n}\n",
            id="namespace_import_via_barrel",
        ),
    ],
)
def test_typescript_cross_unit_barrel_reexport(
    tmp_path: Path, barrel_export: str, caller_source: str
) -> None:
    repo = tmp_path / "repo"
    for pkg in ("pkg_a", "pkg_m", "pkg_b"):
        (repo / pkg).mkdir(parents=True)
        (repo / pkg / "tsconfig.json").write_text("{}")

    models = repo / "pkg_a" / "models.ts"
    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export class Beta { run(): void {} }\n"
        "export type Item = Alpha;\n"
    )
    (repo / "pkg_m" / "index.ts").write_text(barrel_export)
    (repo / "pkg_b" / "caller.ts").write_text(caller_source)

    run_index(repo, tier2_only=True)

    models.write_text(
        "export class Alpha { run(): void {} }\n"
        "export class Beta { run(): void {} }\n"
        "export type Item = Beta;\n"
    )

    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)


def test_python_cross_unit_wildcard_import(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "__init__.py").write_text("")
    (repo / "pkg_b" / "__init__.py").write_text("")

    models = repo / "pkg_a" / "models.py"
    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Alpha\n"
    )
    (repo / "pkg_b" / "caller.py").write_text(
        "from pkg_a.models import *\n\ndef handle(b: Box) -> None:\n    b.item.run()\n"
    )

    run_index(repo, tier2_only=True)

    models.write_text(
        "class Alpha:\n    def run(self) -> None:\n        pass\n\n"
        "class Beta:\n    def run(self) -> None:\n        pass\n\n"
        "class Box:\n    item: Beta\n"
    )

    run_index(repo, tier2_only=True)
    _assert_matches_force_full(repo)
