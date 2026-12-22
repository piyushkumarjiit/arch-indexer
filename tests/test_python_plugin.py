# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for A-4: Litestar DI service hooks, litestar_queues @task, and aiohttp/socketio."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.reach import query_reach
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


def _entrypoints(db_path: Path) -> list[tuple[str, str, str | None, str | None]]:
    with IndexStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT kind, name, route_or_trigger, symbol_fqname FROM entrypoints ORDER BY name"
        ).fetchall()
    return [(r[0], r[1], r[2], r[3]) for r in rows]


def test_litestar_inherited_service_hook_reach(tmp_path: Path) -> None:
    """Controller DI service.create() connects to subclass to_model_on_create() hook."""
    repo = tmp_path / "repo"
    (repo / "app" / "services").mkdir(parents=True)
    (repo / "app" / "controllers").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "services" / "__init__.py").write_text(
        "from ._team import TeamService\n__all__ = ['TeamService']\n",
        encoding="utf-8",
    )
    (repo / "app" / "services" / "_team.py").write_text(
        """\
from advanced_alchemy.extensions.litestar import service


class TeamService(service.SQLAlchemyAsyncRepositoryService[object]):
    async def to_model_on_create(self, data: dict) -> dict:
        return await self._populate_slug(data)

    async def _populate_slug(self, data: dict) -> dict:
        return data
""",
        encoding="utf-8",
    )
    (repo / "app" / "controllers" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "controllers" / "_team.py").write_text(
        """\
from litestar import Controller, post
from app.services import TeamService


class TeamController(Controller):
    path = "/api/teams"

    @post(path="")
    async def create_team(self, teams_service: TeamService, data: dict) -> dict:
        return await teams_service.create(data, auto_commit=True)
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert (
        "app.controllers._team.TeamController.create_team",
        "app.services._team.TeamService.to_model_on_create",
    ) in edges

    with IndexStore(paths.index_db) as store:
        res = query_reach(
            store.conn, "app.services._team.TeamService.to_model_on_create", repo=repo
        )
    assert any(
        c["entrypoint"]["route_or_trigger"] == "/api/teams" and len(c["edges"]) >= 1
        for c in res["chains"]
    )


def test_litestar_queues_task_cron_and_queue_entrypoints(tmp_path: Path) -> None:
    """@task(...) from litestar_queues emits cron and queue_consumer entrypoints."""
    repo = tmp_path / "repo"
    (repo / "app" / "jobs").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "jobs" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "jobs" / "tasks.py").write_text(
        """\
from litestar_queues import task


async def _refresh_account() -> None:
    pass


async def _send_mail() -> None:
    pass


@task("accounts.refresh_oauth_tokens", queue="maintenance", cron="*/15 * * * *")
async def refresh_oauth_tokens() -> None:
    await _refresh_account()


@task("email.send_welcome", queue="emails")
async def send_welcome_email_task() -> None:
    await _send_mail()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    eps = _entrypoints(paths.index_db)
    assert (
        "cron",
        "refresh_oauth_tokens",
        "*/15 * * * *",
        "app.jobs.tasks.refresh_oauth_tokens",
    ) in eps
    assert (
        "queue_consumer",
        "send_welcome_email_task",
        "email.send_welcome",
        "app.jobs.tasks.send_welcome_email_task",
    ) in eps

    with IndexStore(paths.index_db) as store:
        cron_res = query_reach(store.conn, "app.jobs.tasks._refresh_account", repo=repo)
        mail_res = query_reach(store.conn, "app.jobs.tasks._send_mail", repo=repo)
    assert any(
        c["entrypoint"]["symbol_fqname"] == "app.jobs.tasks.refresh_oauth_tokens"
        for c in cron_res["chains"]
    )
    assert any(
        c["entrypoint"]["symbol_fqname"] == "app.jobs.tasks.send_welcome_email_task"
        for c in mail_res["chains"]
    )


def test_aiohttp_and_socketio_sibling_singleton_calls(tmp_path: Path) -> None:
    """aiohttp/socketio handlers in non-package app/ resolve sibling module singletons."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        "[project]\nname = 'demo'\nversion = '0.1.0'\n"
        "[tool.pytest.ini_options]\npythonpath = ['.', 'app']\n",
        encoding="utf-8",
    )
    (repo / "app" / "ytdl.py").write_text(
        """\
class DownloadQueue:
    def add(self, url: str) -> None:
        self._enqueue(url)

    def _enqueue(self, url: str) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "app" / "bg_tasks.py").write_text(
        """\
def create_task(coro: object) -> None:
    pass
""",
        encoding="utf-8",
    )
    (repo / "app" / "main.py").write_text(
        """\
from aiohttp import web
import socketio
import bg_tasks
from ytdl import DownloadQueue

routes = web.RouteTableDef()
sio = socketio.AsyncServer()
dqueue = DownloadQueue()


@routes.post("/add")
async def add(request: web.Request) -> web.Response:
    dqueue.add("https://example.com")
    return web.Response(text="ok")


@sio.event
async def connect(sid: str, environ: dict) -> None:
    bg_tasks.create_task(None)
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("app.main.add", "app.ytdl.DownloadQueue.add") in edges
    assert ("app.main.connect", "app.bg_tasks.create_task") in edges

    with IndexStore(paths.index_db) as store:
        res = query_reach(store.conn, "app.ytdl.DownloadQueue._enqueue", repo=repo)
    assert any(
        c["entrypoint"]["route_or_trigger"] == "/add" and len(c["edges"]) >= 2
        for c in res["chains"]
    )


def test_extra_pythonpath_precedence_over_other_project(tmp_path: Path) -> None:
    """Own project's extra pythonpath wins over another project's unique top-level module."""
    repo = tmp_path / "repo"
    (repo / "proj_a" / "app").mkdir(parents=True)
    (repo / "proj_a" / "pyproject.toml").write_text(
        "[project]\nname = 'proj-a'\nversion = '0.1.0'\n"
        "[tool.pytest.ini_options]\npythonpath = ['app']\n",
        encoding="utf-8",
    )
    (repo / "proj_a" / "app" / "config.py").write_text(
        "def get_setting() -> str:\n    return 'a'\n",
        encoding="utf-8",
    )
    (repo / "proj_a" / "app" / "main.py").write_text(
        "from config import get_setting\n\ndef run() -> str:\n    return get_setting()\n",
        encoding="utf-8",
    )

    (repo / "proj_b").mkdir(parents=True)
    (repo / "proj_b" / "pyproject.toml").write_text(
        "[project]\nname = 'proj-b'\nversion = '0.1.0'\n",
        encoding="utf-8",
    )
    (repo / "proj_b" / "config.py").write_text(
        "def get_setting() -> str:\n    return 'b'\n",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("proj_a.app.main.run", "proj_a.app.config.get_setting") in edges
    assert ("proj_a.app.main.run", "proj_b.config.get_setting") not in edges

