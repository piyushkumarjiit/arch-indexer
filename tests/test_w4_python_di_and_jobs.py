# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-6b: Python barrel DI, root-package reexports, SAQ list-var jobs, and reach."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.query import resolve_symbol
from arch_indexer.store import IndexStore


def _index_repo(repo: Path, cache: Path, docs: Path) -> RepoCachePaths:
    main(["index", "--offline", str(repo), "--cache-dir", str(cache), "--docs-dir", str(docs)])
    return RepoCachePaths.from_repo(repo, cache_dir_override=cache)


def _call_edges(db_path: Path) -> set[tuple[str, str]]:
    with IndexStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT caller_fqname, callee_fqname FROM call_edges WHERE edge_kind = 'call'"
        ).fetchall()
    return {(r[0], r[1]) for r in rows}


def _entrypoints(db_path: Path) -> list[tuple[str, str, str | None]]:
    with IndexStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT kind, name, symbol_fqname FROM entrypoints ORDER BY name"
        ).fetchall()
    return [(r[0], r[1], r[2]) for r in rows]


def test_barrel_reexport_di_annotated_and_async_with(tmp_path: Path) -> None:
    """Barrel __init__.py re-exports, Annotated, and async with factory() resolve."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text(
        "from .impl import UserService\n__all__ = ['UserService']\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "impl.py").write_text(
        "class UserService:\n    def upload_avatar(self) -> None:\n        pass\n",
        encoding="utf-8",
    )
    (repo / "ctx.py").write_text(
        """\
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pkg import UserService


@asynccontextmanager
async def get_service() -> AsyncIterator[UserService]:
    yield UserService()
""",
        encoding="utf-8",
    )
    (repo / "routes.py").write_text(
        """\
from typing import Annotated
from ctx import get_service
from pkg import UserService


class Dependency:
    pass


def endpoint(svc: Annotated[UserService, Dependency()]) -> None:
    svc.upload_avatar()


async def ctx_endpoint() -> None:
    async with get_service() as svc:
        svc.upload_avatar()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("routes.endpoint", "pkg.impl.UserService.upload_avatar") in edges
    assert ("routes.ctx_endpoint", "pkg.impl.UserService.upload_avatar") in edges


def test_saq_list_var_and_cron_job_expansion(tmp_path: Path) -> None:
    """SAQ QueueConfig(tasks=TASKS, cron_jobs=CRON_JOBS) expands list variables and CronJob."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "saq-app"\ndependencies = ["saq", "litestar-saq"]\n',
        encoding="utf-8",
    )
    (repo / "tasks.py").write_text(
        """\
from saq import CronJob


async def run_job(ctx) -> None:
    pass


async def cleanup_job(ctx) -> None:
    pass


TASKS = [run_job]
CRON_JOBS = [CronJob(cleanup_job, cron="0 * * * *")]
""",
        encoding="utf-8",
    )
    (repo / "config.py").write_text(
        """\
from saq import QueueConfig
from tasks import CRON_JOBS, TASKS

queue = QueueConfig(tasks=TASKS, cron_jobs=CRON_JOBS)
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    eps = _entrypoints(paths.index_db)
    job_symbols = {fq for kind, _name, fq in eps if kind == "job"}
    assert "tasks.run_job" in job_symbols
    assert "tasks.cleanup_job" in job_symbols


def test_saq_unrelated_string_list_emits_no_jobs(tmp_path: Path) -> None:
    """Unrelated string list ITEMS = ['a', 'b'] emits 0 job entrypoints."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "saq-neg"\ndependencies = ["saq"]\n',
        encoding="utf-8",
    )
    (repo / "worker.py").write_text(
        """\
from saq import QueueConfig

ITEMS = ["a", "b"]
queue = QueueConfig(tasks=ITEMS)
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    eps = _entrypoints(paths.index_db)
    jobs = [e for e in eps if e[0] == "job"]
    assert jobs == []


def test_socketio_module_singleton_and_asyncio_create_task_reach(tmp_path: Path) -> None:
    """@sio.event/@sio.on, module singletons, app['k'], and asyncio.create_task form reach."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sio-app"\ndependencies = ["aiohttp", "python-socketio"]\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        """\
import asyncio
import socketio
from aiohttp import web


class DownloadQueue:
    def add(self, url: str) -> None:
        asyncio.create_task(self.process())

    async def process(self) -> None:
        pass


sio = socketio.AsyncServer()
dqueue = DownloadQueue()
app = web.Application()
app["subqueue"] = DownloadQueue()


@sio.event
async def connect(sid, environ) -> None:
    pass


@sio.on("add")
async def on_add(sid, data) -> None:
    dqueue.add(data["url"])


async def http_add(request) -> None:
    request.app["subqueue"].add("https://example.com")
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    eps = _entrypoints(paths.index_db)
    event_names = {name for kind, name, _fq in eps if kind == "event"}
    assert "connect" in event_names
    assert "on_add" in event_names

    edges = _call_edges(paths.index_db)
    assert ("app.on_add", "app.DownloadQueue.add") in edges
    assert ("app.DownloadQueue.add", "app.DownloadQueue.process") in edges
    assert ("app.http_add", "app.DownloadQueue.add") in edges


def test_root_package_reexports_alias_resolution(tmp_path: Path) -> None:
    """Stripped top-level package root emits reexports so canonical archivebox.* queries resolve."""
    repo = tmp_path / "repo"
    (repo / "archivebox" / "api").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "archivebox"\n',
        encoding="utf-8",
    )
    (repo / "archivebox" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "archivebox" / "api" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "archivebox" / "api" / "auth.py").write_text(
        "def login() -> None:\n    pass\n",
        encoding="utf-8",
    )
    (repo / "archivebox" / "main.py").write_text(
        "from api.auth import login\n\ndef run() -> None:\n    login()\n",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    with IndexStore(paths.index_db) as store:
        rels = store.conn.execute(
            "SELECT source_fqname, target_fqname FROM symbol_relations WHERE kind = 'reexports'"
        ).fetchall()
        rel_pairs = {(r[0], r[1]) for r in rels}
        assert ("archivebox.api.auth", "api.auth") in rel_pairs

        res = resolve_symbol(store.conn, "archivebox.api.auth.login")
        assert res.found
        assert "api.auth.login" in res.fqnames


def test_create_task_coro_var_no_bogus_call_edge_and_app_key_after_handler(tmp_path: Path) -> None:
    """create_task(coro_var) emits no bogus call edge and app['k'] resolves regardless of order."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "aio-app"\ndependencies = ["aiohttp"]\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        """\
import asyncio
from aiohttp import web


def coro() -> None:
    pass


class DownloadQueue:
    def add(self, url: str) -> None:
        coro = self.process()
        asyncio.create_task(coro)

    async def process(self) -> None:
        pass


async def http_add(request) -> None:
    request.app["subqueue"].add("https://example.com")


async def http_late(request) -> None:
    request.app["latequeue"].add("https://example.com")


def make_app():
    app = web.Application()
    app["latequeue"] = DownloadQueue()
    return app


app = web.Application()
app["subqueue"] = DownloadQueue()
app.add_routes([web.post("/add", http_add)])
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("app.DownloadQueue.add", "app.DownloadQueue.process") in edges
    assert ("app.DownloadQueue.add", "app.coro") not in edges
    assert ("app.http_add", "app.DownloadQueue.add") in edges
    assert ("app.http_late", "app.DownloadQueue.add") in edges


def test_saq_relative_and_dotted_module_list_const_imports(tmp_path: Path) -> None:
    """SAQ list-constant expansion resolves relative imports and dotted module imports."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "saq-rel"\ndependencies = ["saq", "litestar-saq"]\n',
        encoding="utf-8",
    )
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "tasks.py").write_text(
        """\
from saq import CronJob


async def rel_from_job(ctx) -> None:
    pass


async def rel_mod_job(ctx) -> None:
    pass


async def dotted_job(ctx) -> None:
    pass


REL_TASKS = [rel_from_job]
REL_CRON = [CronJob(rel_mod_job, cron="0 * * * *")]
DOTTED_TASKS = [dotted_job]
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "config.py").write_text(
        """\
from saq import QueueConfig
from .tasks import REL_TASKS
from . import tasks

q1 = QueueConfig(tasks=REL_TASKS, cron_jobs=tasks.REL_CRON)
""",
        encoding="utf-8",
    )
    (repo / "runner.py").write_text(
        """\
import pkg.tasks
from saq import QueueConfig

q2 = QueueConfig(tasks=pkg.tasks.DOTTED_TASKS)
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    eps = _entrypoints(paths.index_db)
    job_symbols = {fq for kind, _name, fq in eps if kind == "job"}
    assert "pkg.tasks.rel_from_job" in job_symbols
    assert "pkg.tasks.rel_mod_job" in job_symbols
    assert "pkg.tasks.dotted_job" in job_symbols


def test_saq_composed_imported_list_consts(tmp_path: Path) -> None:
    """Local list constants composed from imported SAQ list constants expand all jobs."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "saq-comp"\ndependencies = ["saq", "litestar-saq"]\n',
        encoding="utf-8",
    )
    (repo / "tasks.py").write_text(
        """\
async def remote_job(ctx) -> None:
    pass


TASKS = [remote_job]
""",
        encoding="utf-8",
    )
    (repo / "config.py").write_text(
        """\
from saq import QueueConfig
from tasks import TASKS


async def local_star_job(ctx) -> None:
    pass


async def local_add_job(ctx) -> None:
    pass


STAR_TASKS = [*TASKS, local_star_job]
ADD_TASKS = TASKS + [local_add_job]
q1 = QueueConfig(tasks=STAR_TASKS)
q2 = QueueConfig(tasks=ADD_TASKS)
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    eps = _entrypoints(paths.index_db)
    job_names = {name for kind, name, _fq in eps if kind == "job"}
    job_symbols = {fq for kind, _name, fq in eps if kind == "job"}
    assert "TASKS" not in job_names
    assert "tasks.remote_job" in job_symbols
    assert "config.local_star_job" in job_symbols
    assert "config.local_add_job" in job_symbols


def test_root_package_prefixed_import_resolves_call_edges(tmp_path: Path) -> None:
    """Root-package-prefixed imports resolve via resolve_django_module.

    External refs must not be shadowed by same-named local definitions.
    """
    repo = tmp_path / "repo"
    (repo / "archivebox" / "api").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "archivebox"\n\n'
        '[tool.setuptools.packages.find]\nwhere = ["archivebox"]\n',
        encoding="utf-8",
    )
    (repo / "archivebox" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "archivebox" / "api" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "archivebox" / "api" / "auth.py").write_text(
        "def login() -> None:\n    pass\n",
        encoding="utf-8",
    )
    (repo / "archivebox" / "views.py").write_text(
        """\
import archivebox.api.auth as auth_mod
from archivebox.api.auth import login
from third_party import helper


def helper() -> None:
    pass


def handle() -> None:
    login()
    auth_mod.login()
""",
        encoding="utf-8",
    )
    (repo / "archivebox" / "consumer.py").write_text(
        """\
import archivebox.views as v


def call_local() -> None:
    from archivebox.api.auth import login

    login()
    v.handle()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("views.handle", "api.auth.login") in edges
    assert ("consumer.call_local", "api.auth.login") in edges
    assert ("consumer.call_local", "views.handle") in edges
    with IndexStore(paths.index_db) as store:
        imp_targets = {
            r[0]
            for r in store.conn.execute(
                "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'import'"
            ).fetchall()
        }
        unresolved_imports = {
            r[0]
            for r in store.conn.execute(
                "SELECT raw_symbol FROM unresolved_refs WHERE ref_kind = 'import'"
            ).fetchall()
        }
    assert "api.auth.login" in imp_targets
    assert "api.auth" in imp_targets
    assert "views" in imp_targets
    assert "views.helper" not in imp_targets
    assert "third_party.helper" in unresolved_imports


def test_cross_file_imported_module_singleton_resolves_call_edges(tmp_path: Path) -> None:
    """Module-level singletons imported across files (directly, via barrel, or module attr) resolve."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text(
        "from .queues import dqueue\n__all__ = ['dqueue']\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "queues.py").write_text(
        """\
class DownloadQueue:
    def add(self, url: str) -> None:
        pass


dqueue = DownloadQueue()
""",
        encoding="utf-8",
    )
    (repo / "handlers.py").write_text(
        """\
import pkg.queues
from pkg import dqueue


def handle_direct() -> None:
    dqueue.add("https://example.com")


def handle_mod_attr() -> None:
    pkg.queues.dqueue.add("https://example.com")
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("handlers.handle_direct", "pkg.queues.DownloadQueue.add") in edges
    assert ("handlers.handle_mod_attr", "pkg.queues.DownloadQueue.add") in edges
