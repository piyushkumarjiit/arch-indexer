"""Regression tests for incremental Python indexing with cross-file route registration."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index


def _snapshot_entrypoints(cache_dir: Path) -> list[tuple[object, ...]]:
    db_path = next(cache_dir.rglob("index.db"))
    with sqlite3.connect(db_path) as conn:
        return conn.execute(
            """
            SELECT kind, name, method, route_or_trigger, file_path, line,
                   symbol_fqname, auth_status, auth_status_reason
            FROM entrypoints
            ORDER BY file_path, line, route_or_trigger, method, name
            """
        ).fetchall()


def _assert_matches_full_index(repo: Path, inc_cache: Path, tmp_path: Path, tag: str) -> None:
    full_repo = tmp_path / f"full-{tag}"
    full_cache = tmp_path / f"cache-full-{tag}"
    shutil.copytree(repo, full_repo)
    run_index(
        full_repo,
        cache_dir=full_cache,
        docs_dir=str(full_repo / "docs"),
        force_full=True,
        offline=True,
        tier2_only=True,
    )
    inc_eps = _snapshot_entrypoints(inc_cache)
    full_eps = _snapshot_entrypoints(full_cache)
    assert inc_eps == full_eps


def _write_fixture_project(repo: Path) -> None:
    pkg = repo / "myproj"
    core = pkg / "core"
    core.mkdir(parents=True)
    (pkg / "__init__.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
    (core / "__init__.py").write_text("", encoding="utf-8")
    (core / "unrelated.py").write_text(
        "def helper() -> int:\n    return 1\n",
        encoding="utf-8",
    )
    (core / "admin_items.py").write_text(
        """\
from functools import wraps
from django.contrib import admin
from django.urls import path
from myproj import VERSION


def noop_dec(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)
    return wrapper


class Item:
    pass


class ItemAdmin(admin.ModelAdmin):
    def get_urls(self):
        return [
            path("export/", self.admin_site.admin_view(self.export_items), name="export"),
            path("archive/", self.admin_site.admin_view(self.archive_items), name="archive"),
            *super().get_urls(),
        ]

    @noop_dec
    def export_items(self, request):
        return VERSION

    def archive_items(self, request):
        return None
""",
        encoding="utf-8",
    )
    (core / "admin.py").write_text(
        """\
from myproj.core.admin_items import Item, ItemAdmin


def register_admin(admin_site):
    admin_site.register(Item, ItemAdmin)
""",
        encoding="utf-8",
    )
    (core / "views.py").write_text(
        """\
from django.contrib.auth.decorators import login_required


@login_required
def dashboard(request):
    return None
""",
        encoding="utf-8",
    )
    (core / "urls.py").write_text(
        """\
from django.urls import path
from myproj.core.views import dashboard

urlpatterns = [
    path("dashboard/", dashboard, name="dashboard"),
]
""",
        encoding="utf-8",
    )


def test_incremental_python_preserves_cross_file_registered_routes(tmp_path: Path) -> None:
    """Editing an unrelated or dependent file must match a full index on routes and login."""
    repo = tmp_path / "repo"
    inc_cache = tmp_path / "cache-inc"
    _write_fixture_project(repo)

    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=True,
        offline=True,
        tier2_only=True,
    )
    initial_eps = _snapshot_entrypoints(inc_cache)
    routes = {row[3] for row in initial_eps}
    assert "/admin/core/item/export/" in routes
    assert "/admin/core/item/archive/" in routes
    assert "/dashboard/" in routes

    # 1. Edit package __init__.py (imported by both admin_items.py and admin.py).
    init_py = repo / "myproj" / "__init__.py"
    init_py.write_text(
        init_py.read_text(encoding="utf-8") + "\ndef _extra():\n    return 1\n",
        encoding="utf-8",
    )
    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=False,
        offline=True,
        tier2_only=True,
    )
    _assert_matches_full_index(repo, inc_cache, tmp_path, "init-edit")

    # 2. Edit an unrelated file not imported by any route or registration file.
    unrelated = repo / "myproj" / "core" / "unrelated.py"
    unrelated.write_text(
        unrelated.read_text(encoding="utf-8") + "\ndef another_helper() -> int:\n    return 2\n",
        encoding="utf-8",
    )
    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=False,
        offline=True,
        tier2_only=True,
    )
    _assert_matches_full_index(repo, inc_cache, tmp_path, "unrelated-edit")

    # 3. Edit the file defining the registered ModelAdmin routes (admin_items.py).
    admin_items = repo / "myproj" / "core" / "admin_items.py"
    old_line = 'path("archive/", self.admin_site.admin_view(self.archive_items), name="archive"),'
    new_line = (
        old_line + '\n            path("purge/", self.admin_site.admin_view(self.archive_items)),'
    )
    admin_items.write_text(
        admin_items.read_text(encoding="utf-8").replace(old_line, new_line),
        encoding="utf-8",
    )
    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=False,
        offline=True,
        tier2_only=True,
    )
    _assert_matches_full_index(repo, inc_cache, tmp_path, "admin-items-edit")

    # 4. Edit the registration file (admin.py) to remove the registration.
    admin_py = repo / "myproj" / "core" / "admin.py"
    admin_py.write_text(
        "def register_admin(admin_site):\n    pass\n",
        encoding="utf-8",
    )
    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=False,
        offline=True,
        tier2_only=True,
    )
    _assert_matches_full_index(repo, inc_cache, tmp_path, "admin-unregister")


def test_incremental_cross_unit_registration_preserves_routes(tmp_path: Path) -> None:
    """Purges across units must not delete cross-unit entrypoints inserted by earlier units."""
    repo = tmp_path / "repo"
    inc_cache = tmp_path / "cache-inc"
    app_admin = repo / "app_admin"
    core = repo / "core"
    app_admin.mkdir(parents=True)
    core.mkdir(parents=True)
    (app_admin / "__init__.py").write_text("", encoding="utf-8")
    (core / "__init__.py").write_text("", encoding="utf-8")
    (core / "admin_items.py").write_text(
        """\
from django.contrib import admin
from django.urls import path


class Item:
    pass


class ItemAdmin(admin.ModelAdmin):
    def get_urls(self):
        return [
            path("export/", self.admin_site.admin_view(self.export_items), name="export"),
            *super().get_urls(),
        ]

    def export_items(self, request):
        return None
""",
        encoding="utf-8",
    )
    (app_admin / "admin.py").write_text(
        """\
from core.admin_items import Item, ItemAdmin


def register_admin(admin_site):
    admin_site.register(Item, ItemAdmin)
""",
        encoding="utf-8",
    )

    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=True,
        offline=True,
        tier2_only=True,
    )
    assert "/admin/core/item/export/" in {row[3] for row in _snapshot_entrypoints(inc_cache)}

    admin_items = core / "admin_items.py"
    admin_items.write_text(
        admin_items.read_text(encoding="utf-8") + "\nEXTRA = 1\n",
        encoding="utf-8",
    )
    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=False,
        offline=True,
        tier2_only=True,
    )
    _assert_matches_full_index(repo, inc_cache, tmp_path, "cross-unit-edit")


def test_incremental_partial_reindex_expansion_triggers_cross_unit_source(tmp_path: Path) -> None:
    """Files added by partial_reindex_paths must also trigger entrypoint_sources promotion."""
    repo = tmp_path / "repo"
    inc_cache = tmp_path / "cache-inc"
    pkg_a = repo / "pkg_a"
    pkg_b = repo / "pkg_b"
    pkg_a.mkdir(parents=True)
    pkg_b.mkdir(parents=True)
    (pkg_a / "__init__.py").write_text("", encoding="utf-8")
    (pkg_b / "__init__.py").write_text("", encoding="utf-8")
    (pkg_a / "utils.py").write_text(
        "def foo() -> int:\n    return 1\n",
        encoding="utf-8",
    )
    (pkg_b / "helper.py").write_text(
        "from pkg_a.utils import foo\n\ndef run() -> int:\n    return foo()\n",
        encoding="utf-8",
    )
    (pkg_b / "admin_items.py").write_text(
        """\
from functools import wraps
from django.contrib import admin
from django.urls import path
from pkg_b.helper import run


def noop_dec(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)
    return wrapper


class Item:
    pass


class ItemAdmin(admin.ModelAdmin):
    def get_urls(self):
        return [
            path("export/", self.admin_site.admin_view(self.export_items), name="export"),
            *super().get_urls(),
        ]

    @noop_dec
    def export_items(self, request):
        return run()
""",
        encoding="utf-8",
    )
    (pkg_a / "admin.py").write_text(
        """\
from pkg_b.admin_items import Item, ItemAdmin


def register_admin(admin_site):
    admin_site.register(Item, ItemAdmin)
""",
        encoding="utf-8",
    )

    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=True,
        offline=True,
        tier2_only=True,
    )
    assert "/admin/pkg_b/item/export/" in {row[3] for row in _snapshot_entrypoints(inc_cache)}

    (pkg_a / "utils.py").write_text(
        "def bar() -> int:\n    return 2\n",
        encoding="utf-8",
    )
    run_index(
        repo,
        cache_dir=inc_cache,
        docs_dir=str(repo / "docs"),
        force_full=False,
        offline=True,
        tier2_only=True,
    )
    _assert_matches_full_index(repo, inc_cache, tmp_path, "partial-reindex-ep-sources")
