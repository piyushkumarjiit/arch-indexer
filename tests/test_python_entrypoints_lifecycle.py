# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Python argparse deduplication and ASGI lifespan/on_event entrypoints (PR 4a)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.checks.arch import check_arch
from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore


def _index_repo(repo: Path, cache: Path) -> IndexStore:
    main(["index", "--offline", str(repo), "--cache-dir", str(cache)])
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    return IndexStore(paths.index_db)


def test_argparse_inside_main_and_top_level_binding(tmp_path: Path) -> None:
    """``argparse`` in ``__main__``/top-level emits ``symbol_fqname=None`` without orphaning."""
    repo = tmp_path / "repo"
    repo.mkdir()
    in_main = repo / "cli_in_main.py"
    in_main.write_text(
        """\
import argparse


def run_job(limit: int) -> int:
    return limit + 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    run_job(args.limit)
""",
        encoding="utf-8",
    )

    top_level = repo / "cli_top_level.py"
    top_level.write_text(
        """\
import argparse


def do_work() -> str:
    return "ok"


parser = argparse.ArgumentParser()
subparsers = parser.add_subparsers(dest="cmd")
subparsers.add_parser("run")
args = parser.parse_args()
do_work()
""",
        encoding="utf-8",
    )

    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=repo,
        files=[in_main, top_level],
    )
    res = plugin.index_unit_tier2(unit)

    in_main_eps = [e for e in res.entrypoints if e["file_path"] == "cli_in_main.py"]
    assert [e["kind"] for e in in_main_eps] == ["main", "cli"]
    assert in_main_eps[1]["symbol_fqname"] is None

    top_eps = [e for e in res.entrypoints if e["file_path"] == "cli_top_level.py"]
    assert len(top_eps) == 2
    assert all(e["kind"] == "cli" for e in top_eps)
    assert all(e["symbol_fqname"] is None for e in top_eps)

    cache = tmp_path / "cache"
    store = _index_repo(repo, cache)
    store.close()

    result = check_arch(repo, cache_dir=cache)
    assert result.orphan_entrypoints == []


def test_fastapi_lifespan_entrypoint_and_reach(tmp_path: Path) -> None:
    """``FastAPI(lifespan=...)`` emits ``event`` entrypoint, boots, and reaches helpers."""
    repo = tmp_path / "repo"
    repo.mkdir()
    svc = repo / "service.py"
    svc.write_text(
        """\
from contextlib import asynccontextmanager
from fastapi import FastAPI
import uvicorn


def get_embedding_function():
    return "embed"


def load_vector_store(embed):
    return f"vs:{embed}"


@asynccontextmanager
async def lifespan(app: FastAPI):
    emb = get_embedding_function()
    load_vector_store(emb)
    yield


app = FastAPI(lifespan=lifespan)


@app.post("/ask")
def ask():
    return {"embed": get_embedding_function()}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
""",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    store = _index_repo(repo, cache)
    try:
        graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
        reach_emb = query_reach(store.conn, "get_embedding_function")
        reach_vs = query_reach(store.conn, "load_vector_store")
    finally:
        store.close()

    event_nodes = [
        n
        for n in graph["nodes"]
        if n.get("kind") == "entrypoint" and (n.get("metadata") or {}).get("kind") == "event"
    ]
    assert any(
        n.get("label") == "lifespan" or "lifespan" in (n.get("id") or "") for n in event_nodes
    )

    boots_edges = [e for e in graph["edges"] if e.get("kind") == "boots"]
    assert any("__main__" in e["source"] and "lifespan" in e["target"] for e in boots_edges)

    arch_res = check_arch(repo, cache_dir=cache)
    assert arch_res.orphan_entrypoints == []

    assert len(reach_emb["chains"]) >= 1
    assert len(reach_vs["chains"]) >= 1


def test_asgi_on_event_and_add_event_handler(tmp_path: Path) -> None:
    """``@app.on_event`` and ``add_event_handler`` emit ``event`` entrypoints."""
    repo = tmp_path / "repo"
    repo.mkdir()
    mod = repo / "events.py"
    mod.write_text(
        """\
from fastapi import FastAPI
from starlette.applications import Starlette


def init_db():
    pass


def close_db():
    pass


def star_life(app):
    yield


def ignored():
    pass


app = FastAPI()
star_app = Starlette(lifespan=star_life)


@app.on_event("startup")
async def on_start():
    init_db()


@app.on_event("other")
async def on_other():
    ignored()


def cleanup():
    close_db()


star_app.add_event_handler("shutdown", cleanup)
other_obj.add_event_handler("startup", ignored)
""",
        encoding="utf-8",
    )

    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=repo,
        files=[mod],
    )
    res = plugin.index_unit_tier2(unit)

    events = [e for e in res.entrypoints if e["kind"] == "event"]
    by_name = {e["name"]: e for e in events}

    assert set(by_name) == {"star_life", "on_start", "cleanup"}
    assert by_name["star_life"]["route_or_trigger"] == "lifespan"
    assert by_name["star_life"]["symbol_fqname"] == "events.star_life"
    assert by_name["on_start"]["route_or_trigger"] == "on_event:startup"
    assert by_name["on_start"]["symbol_fqname"] == "events.on_start"
    assert by_name["cleanup"]["route_or_trigger"] == "on_event:shutdown"
    assert by_name["cleanup"]["symbol_fqname"] == "events.cleanup"


def test_app_factory_nested_lifecycle_handlers_with_ambiguous_names(tmp_path: Path) -> None:
    """Nested ``lifespan``/``add_event_handler``/calls resolve via enclosing scope."""
    repo = tmp_path / "repo"
    repo.mkdir()
    factory = repo / "app_factory.py"
    factory.write_text(
        """\
from contextlib import asynccontextmanager
from fastapi import FastAPI


def create_app():
    def init_db():
        pass

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db()
        yield

    def on_startup():
        init_db()

    app = FastAPI(lifespan=lifespan)
    app.add_event_handler("startup", on_startup)
    return app
""",
        encoding="utf-8",
    )
    other = repo / "other.py"
    other.write_text(
        """\
def init_db():
    pass


def lifespan(app):
    yield


def on_startup():
    pass
""",
        encoding="utf-8",
    )

    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=repo,
        files=[factory, other],
    )
    res = plugin.index_unit_tier2(unit)

    events = [
        e for e in res.entrypoints if e["file_path"] == "app_factory.py" and e["kind"] == "event"
    ]
    by_name = {e["name"]: e for e in events}
    assert set(by_name) == {"lifespan", "on_startup"}
    assert by_name["lifespan"]["symbol_fqname"] == "app_factory.create_app.lifespan"
    assert by_name["on_startup"]["symbol_fqname"] == "app_factory.create_app.on_startup"

    call_targets = {
        r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == "app_factory.py" and r["ref_kind"] == "call"
    }
    assert "app_factory.create_app.init_db" in call_targets


def test_method_does_not_resolve_unqualified_calls_via_enclosing_class_scope(
    tmp_path: Path,
) -> None:
    """Class bodies are not enclosing lexical scopes for methods defined inside them."""
    repo = tmp_path / "repo"
    repo.mkdir()
    mod = repo / "service.py"
    mod.write_text(
        """\
def validate(x):
    return x


class Service:
    def validate(self, x):
        return validate(x)


class Builder:
    def format(self, x):
        return format(x, "d")
""",
        encoding="utf-8",
    )

    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=repo,
        files=[mod],
    )
    res = plugin.index_unit_tier2(unit)

    call_targets = [
        r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == "service.py" and r["ref_kind"] == "call"
    ]
    assert "service.validate" in call_targets
    assert "service.Service.validate" not in call_targets
    assert "format" in call_targets
    assert "service.Builder.format" not in call_targets
