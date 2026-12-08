"""Tests for Python Type[Base] return propagation and registry dispatch."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.callgraph import build_call_graph
from arch_indexer.cli import main as cli_main
from arch_indexer.config import RepoCachePaths
from arch_indexer.graph import (
    DEFAULT_DISPATCH_FANOUT_CAP,
    DEFAULT_REGISTRY_DISPATCH_CEILING,
    dispatch_over_cap,
    filter_registry_dispatch_targets,
)
from arch_indexer.reach import query_reach


def _write_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return repo


def test_dispatch_over_cap_registry_and_cross_unit_policy() -> None:
    # Ordinary same-unit polymorphism still caps at DEFAULT_DISPATCH_FANOUT_CAP (5).
    assert not dispatch_over_cap("u1", ["u1"] * 5, 5, DEFAULT_DISPATCH_FANOUT_CAP)
    assert dispatch_over_cap("u1", ["u1"] * 6, 6, DEFAULT_DISPATCH_FANOUT_CAP)
    assert dispatch_over_cap("u1", ["u1"] * 6, 6, DEFAULT_DISPATCH_FANOUT_CAP, caller_unit="u1")

    # Decorator-registered plugin family is exempt up to ceiling even within same unit.
    assert not dispatch_over_cap(
        "u1", ["u1"] * 17, 17, DEFAULT_DISPATCH_FANOUT_CAP, is_registry=True
    )
    assert dispatch_over_cap(
        "u1",
        ["u1"] * (DEFAULT_REGISTRY_DISPATCH_CEILING + 1),
        DEFAULT_REGISTRY_DISPATCH_CEILING + 1,
        DEFAULT_DISPATCH_FANOUT_CAP,
        is_registry=True,
    )


def test_filter_registry_dispatch_targets_excludes_undecorated() -> None:
    symbols_by_fq = {
        "pkg.AlphaPass": {"decorators_json": json.dumps(["@register_pass('alpha')"])},
        "pkg.BetaPass": {"decorators_json": json.dumps(["@registry.register('beta')"])},
        "pkg.ArchivedPass": {"decorators_json": "[]"},
    }
    filtered, is_reg = filter_registry_dispatch_targets(
        ["pkg.AlphaPass.run", "pkg.ArchivedPass.run", "pkg.BetaPass.run"],
        symbols_by_fq,
    )
    assert is_reg is True
    assert filtered == ["pkg.AlphaPass.run", "pkg.BetaPass.run"]

    plain_syms = {
        "pkg.PlainA": {"decorators_json": "[]"},
        "pkg.PlainB": {"decorators_json": json.dumps(["@dataclass"])},
    }
    unfiltered, is_reg_plain = filter_registry_dispatch_targets(
        ["pkg.PlainA.run", "pkg.PlainB.run"],
        plain_syms,
    )
    assert is_reg_plain is False
    assert unfiltered == ["pkg.PlainA.run", "pkg.PlainB.run"]


def test_python_type_base_return_propagation(tmp_path: Path) -> None:
    repo = _write_repo(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/base.py": (
                "from typing import Optional, Type\n\n"
                "class Engine:\n"
                "    def start(self) -> None:\n"
                "        pass\n\n"
                "class DieselEngine(Engine):\n"
                "    def start(self) -> None:\n"
                "        pass\n\n"
                "def get_engine_cls(kind: str) -> Type[Engine]:\n"
                "    return DieselEngine\n\n"
                "def get_opt_engine_cls() -> Optional[type[Engine]]:\n"
                "    return DieselEngine\n"
            ),
            "app.py": (
                "from pkg.base import get_engine_cls, get_opt_engine_cls\n\n"
                "def run_via_factory() -> None:\n"
                "    cls = get_engine_cls('diesel')\n"
                "    eng = cls()\n"
                "    eng.start()\n\n"
                "def run_via_opt_factory() -> None:\n"
                "    cls = get_opt_engine_cls()\n"
                "    if cls is not None:\n"
                "        eng = cls()\n"
                "        eng.start()\n"
            ),
        },
    )
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    rc = cli_main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--cache-dir",
            str(cache),
            "--docs-dir",
            str(docs),
        ]
    )
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    conn = sqlite3.connect(db_path)
    try:
        cg = build_call_graph(conn)
        factory_callees = {e.callee for e in cg.forward.get("app.run_via_factory", [])}
        opt_callees = {e.callee for e in cg.forward.get("app.run_via_opt_factory", [])}
        assert "pkg.base.Engine.start" in factory_callees
        assert "pkg.base.DieselEngine.start" in factory_callees
        assert "pkg.base.Engine.start" in opt_callees
        assert "pkg.base.DieselEngine.start" in opt_callees
    finally:
        conn.close()


def test_python_registry_dispatch_end_to_end_and_archived_excluded(tmp_path: Path) -> None:
    pass_classes = "\n".join(
        f"@register_pass('{i}')\n"
        f"class Pass{i}(PassRunner):\n"
        f"    def run(self) -> None:\n"
        f"        pass\n"
        for i in range(8)
    )
    repo = _write_repo(
        tmp_path,
        {
            "pipeline/__init__.py": "",
            "pipeline/registry.py": (
                "from typing import Type\n\n"
                "def register_pass(name: str):\n"
                "    return lambda cls: cls\n\n"
                "class PassRunner:\n"
                "    def run(self) -> None:\n"
                "        pass\n\n"
                "def get_runner(name: str) -> Type[PassRunner]:\n"
                "    return PassRunner\n\n"
                "def run_pass_worker(name: str) -> None:\n"
                "    runner_cls = get_runner(name)\n"
                "    runner = runner_cls()\n"
                "    runner.run()\n"
            ),
            "pipeline/passes.py": (
                "from pipeline.registry import PassRunner, register_pass\n\n" + pass_classes + "\n"
                "class ArchivedPass(PassRunner):\n"
                "    def run(self) -> None:\n"
                "        pass\n"
            ),
            "worker.py": (
                "from pipeline.registry import get_runner\n\n"
                "def process_job(name: str) -> None:\n"
                "    runner_cls = get_runner(name)\n"
                "    runner = runner_cls()\n"
                "    runner.run()\n\n"
                "if __name__ == '__main__':\n"
                "    process_job('0')\n"
            ),
        },
    )
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    rc = cli_main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--cache-dir",
            str(cache),
            "--docs-dir",
            str(docs),
        ]
    )
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    conn = sqlite3.connect(db_path)
    try:
        cg = build_call_graph(conn)
        worker_dispatch = {
            e.callee for e in cg.forward.get("worker.process_job", []) if e.kind == "dispatch"
        }
        reg_dispatch = {
            e.callee
            for e in cg.forward.get("pipeline.registry.run_pass_worker", [])
            if e.kind == "dispatch"
        }
        expected = {f"pipeline.passes.Pass{i}.run" for i in range(8)}
        assert expected <= worker_dispatch
        assert expected <= reg_dispatch
        assert "pipeline.passes.ArchivedPass.run" not in worker_dispatch
        assert "pipeline.passes.ArchivedPass.run" not in reg_dispatch

        reach = query_reach(conn, "pipeline.passes.Pass0.run")
        chains = reach.get("chains") or []
        assert chains, "expected reach chain from worker.__main__ -> process_job -> Pass0.run"
        assert any("worker.process_job" in str(c) for c in chains)

        persisted_dispatch = {
            r[0]
            for r in conn.execute(
                "SELECT callee_fqname FROM call_edges WHERE edge_kind = 'dispatch'"
            ).fetchall()
        }
        assert expected <= persisted_dispatch
        assert "pipeline.passes.ArchivedPass.run" not in persisted_dispatch
    finally:
        conn.close()


def test_local_undecorated_same_unit_polymorphism_still_capped(tmp_path: Path) -> None:
    subs = "\n".join(
        f"class Sub{i}(Base):\n    def act(self) -> None:\n        pass\n"
        for i in range(DEFAULT_DISPATCH_FANOUT_CAP + 2)
    )
    repo = _write_repo(
        tmp_path,
        {
            "local_poly.py": (
                "class Base:\n"
                "    def act(self) -> None:\n"
                "        pass\n\n" + subs + "\ndef call_base(b: Base) -> None:\n"
                "    b.act()\n"
            ),
        },
    )
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    rc = cli_main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--cache-dir",
            str(cache),
            "--docs-dir",
            str(docs),
        ]
    )
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    conn = sqlite3.connect(db_path)
    try:
        cg = build_call_graph(conn)
        assert "local_poly.Base.act" in cg.dispatch_dropped
        dispatch_targets = [
            e.callee for e in cg.forward.get("local_poly.call_base", []) if e.kind == "dispatch"
        ]
        assert dispatch_targets == []
    finally:
        conn.close()


def test_filter_registry_ignores_register_in_decorator_arguments() -> None:
    syms = {
        "pkg.RouteHandler": {"decorators_json": json.dumps(['@app.route("/register")'])},
        "pkg.MetricHandler": {"decorators_json": json.dumps(['@metric("register_time")'])},
        "pkg.JavaHandler": {"decorators_json": json.dumps(['@RequestMapping("/api/register")'])},
        "pkg.PlainHandler": {"decorators_json": "[]"},
    }
    targets = [
        "pkg.RouteHandler.handle",
        "pkg.MetricHandler.handle",
        "pkg.JavaHandler.handle",
        "pkg.PlainHandler.handle",
    ]
    filtered, is_reg = filter_registry_dispatch_targets(targets, syms)
    assert is_reg is False
    assert filtered == targets


def test_query_reach_same_unit_registry_and_archived_excluded(tmp_path: Path) -> None:
    pass_classes = "\n".join(
        f"@register_pass('{i}')\n"
        f"class Pass{i}(PassRunner):\n"
        f"    def run(self) -> None:\n"
        f"        pass\n"
        for i in range(DEFAULT_DISPATCH_FANOUT_CAP + 2)
    )
    repo = _write_repo(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'single-unit'\nversion = '0.1.0'\n",
            "app.py": (
                "from typing import Type\n\n"
                "def register_pass(name: str):\n"
                "    return lambda cls: cls\n\n"
                "class PassRunner:\n"
                "    def run(self) -> None:\n"
                "        pass\n\n"
                + pass_classes
                + "\nclass ArchivedPass(PassRunner):\n"
                "    def run(self) -> None:\n"
                "        pass\n\n"
                "def get_runner(name: str) -> Type[PassRunner]:\n"
                "    return PassRunner\n\n"
                "def run_job(name: str) -> None:\n"
                "    cls = get_runner(name)\n"
                "    runner = cls()\n"
                "    runner.run()\n\n"
                "if __name__ == '__main__':\n"
                "    run_job('0')\n"
            ),
        },
    )
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    rc = cli_main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--cache-dir",
            str(cache),
            "--docs-dir",
            str(docs),
        ]
    )
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    conn = sqlite3.connect(db_path)
    try:
        reach_pass0 = query_reach(conn, "app.Pass0.run")
        assert reach_pass0.get("chains"), "expected reach chain for registered Pass0 in same unit"
        reach_archived = query_reach(conn, "app.ArchivedPass.run")
        assert not reach_archived.get("chains"), "ArchivedPass must be excluded from reach chains"
    finally:
        conn.close()


def test_python_type_base_in_param_and_init(tmp_path: Path) -> None:
    repo = _write_repo(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/runners.py": (
                "from typing import Type\n\n"
                "class PassRunner:\n"
                "    def run(self) -> None:\n"
                "        pass\n\n"
                "class FastRunner(PassRunner):\n"
                "    def run(self) -> None:\n"
                "        pass\n\n"
                "def get_runner(name: str) -> Type[PassRunner]:\n"
                "    return FastRunner\n\n"
                "def execute_with_param(runner_cls: Type[PassRunner]) -> None:\n"
                "    runner = runner_cls()\n"
                "    runner.run()\n\n"
                "class Worker:\n"
                "    def __init__(self, name: str) -> None:\n"
                "        runner_cls = get_runner(name)\n"
                "        self.runner = runner_cls()\n\n"
                "    def work(self) -> None:\n"
                "        self.runner.run()\n"
            ),
        },
    )
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    rc = cli_main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--cache-dir",
            str(cache),
            "--docs-dir",
            str(docs),
        ]
    )
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    conn = sqlite3.connect(db_path)
    try:
        cg = build_call_graph(conn)
        param_callees = {e.callee for e in cg.forward.get("pkg.runners.execute_with_param", [])}
        init_callees = {e.callee for e in cg.forward.get("pkg.runners.Worker.work", [])}
        assert "pkg.runners.PassRunner.run" in param_callees
        assert "pkg.runners.FastRunner.run" in param_callees
        assert "pkg.runners.PassRunner.run" in init_callees
        assert "pkg.runners.FastRunner.run" in init_callees
    finally:
        conn.close()
