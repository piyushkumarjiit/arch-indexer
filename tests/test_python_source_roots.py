"""Tests for manifest-driven and fallback Python source-root derivation."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin, _module_info


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_manifest_source_roots_uv_setuptools_poetry_hatch_ruff_pyright(tmp_path: Path) -> None:
    # 1. uv_build module-root
    uv_repo = tmp_path / "uv_repo"
    _write(uv_repo / "pyproject.toml", '[tool.uv.build-backend]\nmodule-root = "src/py"\n')
    _write(uv_repo / "src/py/app/users.py", "def get_user():\n    pass\n")
    assert _module_info(uv_repo, "src/py/app/users.py", {}) == (
        "app.users",
        "app.users",
        False,
        "",
    )

    # 2. setuptools package-dir and packages.find.where
    st_repo = tmp_path / "st_repo"
    _write(
        st_repo / "pyproject.toml",
        '[tool.setuptools]\npackage-dir = {"" = "src/py"}\n',
    )
    _write(st_repo / "src/py/app/models.py", "class User:\n    pass\n")
    assert _module_info(st_repo, "src/py/app/models.py", {}) == (
        "app.models",
        "app.models",
        False,
        "",
    )

    st_find = tmp_path / "st_find"
    _write(
        st_find / "pyproject.toml",
        '[tool.setuptools.packages.find]\nwhere = ["src/py"]\n',
    )
    _write(st_find / "src/py/app/views.py", "def index():\n    pass\n")
    assert _module_info(st_find, "src/py/app/views.py", {}) == (
        "app.views",
        "app.views",
        False,
        "",
    )

    # 3. poetry packages[].from
    po_repo = tmp_path / "po_repo"
    _write(
        po_repo / "pyproject.toml",
        '[tool.poetry]\npackages = [{ include = "app", from = "src/py" }]\n',
    )
    _write(po_repo / "src/py/app/service.py", "class Svc:\n    pass\n")
    assert _module_info(po_repo, "src/py/app/service.py", {}) == (
        "app.service",
        "app.service",
        False,
        "",
    )

    # 4. hatch sources & packages
    ha_repo = tmp_path / "ha_repo"
    _write(
        ha_repo / "pyproject.toml",
        '[tool.hatch.build.targets.wheel]\nsources = ["src/py"]\n',
    )
    _write(ha_repo / "src/py/app/api.py", "def handler():\n    pass\n")
    assert _module_info(ha_repo, "src/py/app/api.py", {}) == (
        "app.api",
        "app.api",
        False,
        "",
    )

    ha_pkg = tmp_path / "ha_pkg"
    _write(
        ha_pkg / "pyproject.toml",
        '[tool.hatch.build.targets.wheel]\npackages = ["src/py/app"]\n',
    )
    _write(ha_pkg / "src/py/app/cli.py", "def main():\n    pass\n")
    assert _module_info(ha_pkg, "src/py/app/cli.py", {}) == (
        "app.cli",
        "app.cli",
        False,
        "",
    )

    # 5. ruff src & pyright extraPaths
    rf_repo = tmp_path / "rf_repo"
    _write(rf_repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src/py"]\n')
    _write(rf_repo / "src/py/app/worker.py", "def run():\n    pass\n")
    assert _module_info(rf_repo, "src/py/app/worker.py", {}) == (
        "app.worker",
        "app.worker",
        False,
        "",
    )

    pr_repo = tmp_path / "pr_repo"
    _write(pr_repo / "pyproject.toml", '[tool.pyright]\nextraPaths = ["src/py"]\n')
    _write(pr_repo / "src/py/app/tasks.py", "def job():\n    pass\n")
    assert _module_info(pr_repo, "src/py/app/tasks.py", {}) == (
        "app.tasks",
        "app.tasks",
        False,
        "",
    )


def test_fallback_source_root_and_di_resolution_without_manifest_key(tmp_path: Path) -> None:
    repo = tmp_path / "app_repo"
    _write(repo / "pyproject.toml", '[project]\nname = "demo"\n')
    _write(repo / "src/py/app/__init__.py", "")
    _write(repo / "src/py/app/domain/__init__.py", "")
    _write(
        repo / "src/py/app/domain/services.py",
        "class UserService:\n    def upload_avatar(self) -> None:\n        pass\n",
    )
    _write(
        repo / "src/py/app/domain/controllers.py",
        (
            "from app.domain.services import UserService\n\n"
            "class ProfileController:\n"
            "    def upload_avatar(self, users_service: UserService) -> None:\n"
            "        users_service.upload_avatar()\n"
        ),
    )

    plugin = PythonPlugin()
    py_files = sorted(repo.rglob("*.py"))
    unit = IndexUnit(
        unit_id="python:.", name="python", language="python", root_dir=repo, files=py_files
    )
    t2 = plugin.index_unit_tier2(unit)

    unresolved_imports = [
        r for r in t2.unresolved_refs if r["ref_kind"] == "import" and "app." in r["raw_symbol"]
    ]
    assert unresolved_imports == []

    call_targets = {r["symbol_fqname"] for r in t2.references if r["ref_kind"] == "call"}
    assert "app.domain.services.UserService.upload_avatar" in call_targets


def test_sibling_projects_preserve_path_unique_stored_modules(tmp_path: Path) -> None:
    _write(tmp_path / "svc_a/pyproject.toml", '[tool.uv.build-backend]\nmodule-root = "src/py"\n')
    _write(tmp_path / "svc_a/src/py/app/mod.py", "x = 1\n")
    _write(tmp_path / "svc_b/pyproject.toml", '[tool.uv.build-backend]\nmodule-root = "src/py"\n')
    _write(tmp_path / "svc_b/src/py/app/mod.py", "x = 2\n")

    cache: dict[tuple[str, ...], bool] = {}
    assert _module_info(tmp_path, "svc_a/src/py/app/mod.py", cache) == (
        "svc_a.app.mod",
        "app.mod",
        False,
        "svc_a",
    )
    assert _module_info(tmp_path, "svc_b/src/py/app/mod.py", cache) == (
        "svc_b.app.mod",
        "app.mod",
        False,
        "svc_b",
    )


def test_src_layout_still_stripped_when_unrelated_manifest_key_declared(tmp_path: Path) -> None:
    """A pyright ``extraPaths`` entry unrelated to packaging must not stop ``src/`` stripping.

    Oracle: PyPA src-layout makes ``src/mypkg/x.py`` importable as ``mypkg.x``; previous
    releases stripped ``src/`` unconditionally.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.pyright]\nextraPaths = ["scripts"]\n')
    _write(repo / "src/mypkg/x.py", "def f():\n    pass\n")
    assert _module_info(repo, "src/mypkg/x.py", {}) == ("mypkg.x", "mypkg.x", False, "")


def test_src_layout_stripped_when_fallback_matches_shallower_package(tmp_path: Path) -> None:
    repo = tmp_path / "mixed"
    _write(repo / "pyproject.toml", '[project]\nname = "mixed"\n')
    _write(repo / "tools/__init__.py", "")
    _write(repo / "tools/run.py", "import tools\nimport mypkg\n")
    _write(repo / "src/mypkg/__init__.py", "")
    _write(repo / "src/mypkg/core.py", "x = 1\n")
    assert _module_info(repo, "src/mypkg/core.py", {})[1] == "mypkg.core"
    assert _module_info(repo, "tools/run.py", {})[1] == "tools.run"


def test_fallback_ignores_packages_of_nested_projects(tmp_path: Path) -> None:
    """A workspace root's inferred source root must not be shadowed by a member project.

    Oracle: ``pkgs/foo`` has its own ``pyproject.toml`` and is therefore a separate project;
    the root project's ``src/py/app/x.py`` is imported as ``app.x`` by its sibling module.
    """
    repo = tmp_path / "ws"
    _write(repo / "pyproject.toml", '[project]\nname = "ws"\n')
    _write(repo / "src/py/app/__init__.py", "")
    _write(repo / "src/py/app/x.py", "import foo\n")
    _write(repo / "src/py/app/y.py", "from app.x import *\n")
    _write(repo / "pkgs/foo/pyproject.toml", '[project]\nname = "foo"\n')
    _write(repo / "pkgs/foo/foo/__init__.py", "")
    _write(repo / "pkgs/__init__.py", "")
    _write(repo / "pkgs/foo/__init__.py", "")
    assert _module_info(repo, "src/py/app/x.py", {})[1] == "app.x"


def test_multiple_declared_roots_keep_stored_modules_path_unique(tmp_path: Path) -> None:
    """Two files must never share a stored module (fqnames are keyed by it).

    Oracle: with ruff ``src = ["src", "tests"]``, ``conftest.py`` and ``tests/conftest.py`` are
    both importable as ``conftest`` (ruff/pytest rootdir semantics), but they are distinct files.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src", "tests"]\n')
    _write(repo / "conftest.py", "x = 1\n")
    _write(repo / "tests/conftest.py", "y = 1\n")
    _write(repo / "tests/helpers.py", "z = 1\n")
    _write(repo / "src/mypkg/core.py", "w = 1\n")
    cache: dict = {}
    top = _module_info(repo, "conftest.py", cache)
    nested = _module_info(repo, "tests/conftest.py", cache)
    assert nested[1] == "conftest"
    assert top[0] != nested[0]
    assert _module_info(repo, "tests/helpers.py", cache)[:2] == ("helpers", "helpers")
    assert _module_info(repo, "src/mypkg/core.py", cache)[:2] == ("mypkg.core", "mypkg.core")


def test_fallback_sibling_roots_keep_stored_modules_path_unique(tmp_path: Path) -> None:
    repo = tmp_path / "mono"
    for svc in ("backend", "worker"):
        _write(repo / f"{svc}/app/__init__.py", "")
        _write(repo / f"{svc}/app/x.py", "from app import y\n")
        _write(repo / f"{svc}/app/y.py", "v = 1\n")
    cache: dict = {}
    backend = _module_info(repo, "backend/app/x.py", cache)
    worker = _module_info(repo, "worker/app/x.py", cache)
    assert backend[1] == worker[1] == "app.x"
    assert backend[0] != worker[0]


def _call_targets(repo: Path) -> set[tuple[str, str]]:
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:.",
        name="python",
        language="python",
        root_dir=repo,
        files=sorted(repo.rglob("*.py")),
    )
    t2 = plugin.index_unit_tier2(unit)
    return {(r["file_path"], r["symbol_fqname"]) for r in t2.references if r["ref_kind"] == "call"}


def test_import_resolves_to_importers_root_when_roots_share_module_names(tmp_path: Path) -> None:
    """``from utils import f`` binds to the ``utils`` on the importer's own source root.

    Oracle: with ruff ``src = ["src", "tests"]`` each root is on ``sys.path`` for its own
    files, so ``src/app.py`` sees ``src/utils.py`` and ``tests/test_app.py`` sees
    ``tests/utils.py``. Resolving to a module name no file is stored under (``utils.f``) or to
    the other root's file is wrong.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src", "tests"]\n')
    _write(repo / "src/utils.py", "def f():\n    pass\n")
    _write(repo / "tests/utils.py", "def f():\n    pass\n")
    _write(repo / "src/app.py", "from utils import f\n\ndef g():\n    f()\n")
    _write(repo / "tests/test_app.py", "from utils import f\n\ndef test_g():\n    f()\n")
    targets = _call_targets(repo)
    assert ("src/app.py", "src.utils.f") in targets
    assert ("tests/test_app.py", "tests.utils.f") in targets


def test_import_resolves_within_fallback_sibling_root(tmp_path: Path) -> None:
    repo = tmp_path / "mono"
    for svc in ("backend", "worker"):
        _write(repo / f"{svc}/app/__init__.py", "")
        _write(repo / f"{svc}/app/y.py", "def h():\n    pass\n")
        _write(repo / f"{svc}/app/x.py", "from app.y import h\n\ndef run():\n    h()\n")
    targets = _call_targets(repo)
    assert ("backend/app/x.py", "backend.app.y.h") in targets
    assert ("worker/app/x.py", "worker.app.y.h") in targets


def test_mirrored_package_keeps_consistent_stored_hierarchy(tmp_path: Path) -> None:
    """A submodule's stored module must sit under its package's stored module.

    Oracle: Python package semantics, where ``pkg.a`` is a child of ``pkg``. When
    ``tests/pkg`` mirrors ``src/pkg`` under ruff ``src = ["src", "tests"]``, the whole
    ``src/pkg`` tree must become path-derived together, not just the colliding ``__init__``.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src", "tests"]\n')
    _write(repo / "src/pkg/__init__.py", "")
    _write(repo / "src/pkg/a.py", "def f():\n    pass\n")
    _write(repo / "tests/pkg/__init__.py", "")
    cache: dict = {}
    assert _module_info(repo, "src/pkg/__init__.py", cache)[:2] == ("src.pkg", "pkg")
    assert _module_info(repo, "src/pkg/a.py", cache)[:2] == ("src.pkg.a", "pkg.a")
    assert _module_info(repo, "tests/pkg/__init__.py", cache)[:2] == ("tests.pkg", "pkg")


def test_top_level_script_imports_top_level_module_over_src_module(tmp_path: Path) -> None:
    """A top-level script run from the project root imports the top-level ``utils.py``.

    Oracle: Python puts the script's directory first on ``sys.path``, so ``app2.py`` at the
    project root sees ``utils.py``, while ``src/app.py`` (on the ``src`` root) sees
    ``src/utils.py``. Picking ``src.utils`` alphabetically for ``app2.py`` is wrong.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[project]\nname = "proj"\n')
    _write(repo / "utils.py", "def u():\n    pass\n")
    _write(repo / "src/utils.py", "def u():\n    pass\n")
    _write(repo / "app2.py", "from utils import u\n\ndef main():\n    u()\n")
    _write(repo / "src/app.py", "from utils import u\n\ndef run():\n    u()\n")
    targets = _call_targets(repo)
    assert ("app2.py", "utils.u") in targets
    assert ("src/app.py", "src.utils.u") in targets


def test_namespace_mirror_module_keeps_consistent_package_hierarchy(tmp_path: Path) -> None:
    """A namespace mirror ``tests/pkg/a.py`` must keep ``src/pkg`` under one prefix.

    Without ``tests/pkg/__init__.py``, ``src/pkg/__init__.py`` must still be stored as
    ``src.pkg`` alongside ``src.pkg.a`` and ``src.pkg.x`` so ``from pkg import helper``
    in ``src/pkg/x.py`` resolves to ``src.pkg.helper`` rather than splitting ``pkg``.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src", "tests"]\n')
    _write(repo / "src/pkg/__init__.py", "def helper():\n    pass\n")
    _write(repo / "src/pkg/a.py", "def a_fn():\n    pass\n")
    _write(
        repo / "src/pkg/x.py",
        "from pkg import helper\n\ndef run():\n    helper()\n",
    )
    _write(repo / "tests/pkg/a.py", "def test_a():\n    pass\n")

    cache: dict = {}
    assert _module_info(repo, "src/pkg/__init__.py", cache)[:2] == ("src.pkg", "pkg")
    assert _module_info(repo, "src/pkg/a.py", cache)[:2] == ("src.pkg.a", "pkg.a")
    assert _module_info(repo, "src/pkg/x.py", cache)[:2] == ("src.pkg.x", "pkg.x")
    assert _module_info(repo, "tests/pkg/a.py", cache)[:2] == ("tests.pkg.a", "pkg.a")

    targets = _call_targets(repo)
    assert ("src/pkg/x.py", "src.pkg.helper") in targets


def test_namespace_mirror_subpackage_keeps_consistent_package_hierarchy(tmp_path: Path) -> None:
    """A namespace mirror ``tests/pkg/sub/__init__.py`` must keep ``src/pkg`` under one prefix."""
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src", "tests"]\n')
    _write(repo / "src/pkg/__init__.py", "def helper():\n    pass\n")
    _write(repo / "src/pkg/sub/__init__.py", "def sub_fn():\n    pass\n")
    _write(
        repo / "src/pkg/x.py",
        "from pkg import helper\n\ndef run():\n    helper()\n",
    )
    _write(repo / "tests/pkg/sub/__init__.py", "def test_sub():\n    pass\n")

    cache: dict = {}
    assert _module_info(repo, "src/pkg/__init__.py", cache)[:2] == ("src.pkg", "pkg")
    assert _module_info(repo, "src/pkg/sub/__init__.py", cache)[:2] == ("src.pkg.sub", "pkg.sub")
    assert _module_info(repo, "src/pkg/x.py", cache)[:2] == ("src.pkg.x", "pkg.x")
    assert _module_info(repo, "tests/pkg/sub/__init__.py", cache)[:2] == (
        "tests.pkg.sub",
        "pkg.sub",
    )

    targets = _call_targets(repo)
    assert ("src/pkg/x.py", "src.pkg.helper") in targets


def test_non_python_directory_does_not_count_as_top_level_collision(tmp_path: Path) -> None:
    """Directories named like a ``src`` package but holding no Python must not rename it.

    A top-level ``app/`` with only frontend/data files and a ``tests/app/`` with only
    fixtures are not importable modules, so ``src/app`` keeps the bare ``app`` fqnames.
    """
    repo = tmp_path / "proj"
    _write(repo / "pyproject.toml", '[tool.ruff]\nsrc = ["src", "tests"]\n')
    _write(repo / "src/app/__init__.py", "def helper():\n    pass\n")
    _write(repo / "src/app/main.py", "from app import helper\n\ndef run():\n    helper()\n")
    _write(repo / "app/page.tsx", "export default function Page() {}\n")
    _write(repo / "tests/app/fixtures/data.json", "{}\n")

    cache: dict = {}
    assert _module_info(repo, "src/app/__init__.py", cache)[:2] == ("app", "app")
    assert _module_info(repo, "src/app/main.py", cache)[:2] == ("app.main", "app.main")

    targets = _call_targets(repo)
    assert ("src/app/main.py", "app.helper") in targets
