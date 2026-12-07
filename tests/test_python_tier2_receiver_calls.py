# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Tier-2 Python self./cls. and local constructor receiver resolution."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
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


def _ref_fqnames(db_path: Path) -> set[str]:
    with IndexStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'call'"
        ).fetchall()
    return {r[0] for r in rows}


def test_self_and_cls_method_calls_with_inheritance(tmp_path: Path) -> None:
    """self.<m> and cls.<m> resolve to enclosing class or unambiguous base class."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "base.py").write_text(
        """\
class BaseRunner:
    def _emit_init(self) -> None:
        pass

    def _emit_failed(self) -> None:
        pass


class MixinA:
    def only_a(self) -> None:
        pass

    def shared(self) -> None:
        pass


class MixinB:
    def shared(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "runner.py").write_text(
        """\
from base import BaseRunner, MixinA, MixinB


class AlprPass(BaseRunner):
    @classmethod
    def from_cfg(cls) -> "AlprPass":
        return cls._build()

    @classmethod
    def _build(cls) -> "AlprPass":
        return cls()

    def _segment(self) -> None:
        self._emit_failed()

    def run(self) -> None:
        self._emit_init()
        self._segment()


class MultiPass(MixinA, MixinB):
    def run(self) -> None:
        self.only_a()
        self.shared()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)

    assert ("runner.AlprPass.run", "runner.AlprPass._segment") in edges
    assert ("runner.AlprPass.run", "base.BaseRunner._emit_init") in edges
    assert ("runner.AlprPass._segment", "base.BaseRunner._emit_failed") in edges
    assert ("runner.AlprPass.from_cfg", "runner.AlprPass._build") in edges
    assert ("runner.MultiPass.run", "base.MixinA.only_a") in edges
    # Ambiguous across MixinA and MixinB: must not guess either base.
    assert ("runner.MultiPass.run", "base.MixinA.shared") not in edges
    assert ("runner.MultiPass.run", "base.MixinB.shared") not in edges


def test_local_constructor_and_init_attr_and_param_annotations(tmp_path: Path) -> None:
    """Local constructors, __init__ self.attr, with-as, and param annotations resolve."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "store.py").write_text(
        """\
class EntityStore:
    def upsert(self, item: str) -> None:
        pass

    def flush(self) -> None:
        pass

    def __enter__(self) -> "EntityStore":
        return self

    def __exit__(self, *args: object) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "worker.py").write_text(
        """\
from typing import Optional
from store import EntityStore


def process_job() -> None:
    job_store = EntityStore()
    job_store.upsert("a")


def save_with_hint(s: Optional[EntityStore]) -> None:
    if s is not None:
        s.flush()


def use_context() -> None:
    with EntityStore() as ctx_store:
        ctx_store.upsert("b")


class Service:
    def before_init(self) -> None:
        self.store.flush()

    def __init__(self) -> None:
        self.store = EntityStore()

    def run(self) -> None:
        self.store.upsert("c")
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)

    assert ("worker.process_job", "store.EntityStore.upsert") in edges
    assert ("worker.save_with_hint", "store.EntityStore.flush") in edges
    assert ("worker.use_context", "store.EntityStore.upsert") in edges
    assert ("worker.Service.run", "store.EntityStore.upsert") in edges
    assert ("worker.Service.before_init", "store.EntityStore.flush") in edges


def test_shadowing_reassignment_and_unknown_gate(tmp_path: Path) -> None:
    """Reassignment, nested shadowing, non-class calls, and missing methods stay safe."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "models.py").write_text(
        """\
class Alpha:
    def ping(self) -> None:
        pass


class Beta:
    def ping(self) -> None:
        pass


def make_alpha() -> Alpha:
    return Alpha()


def unknown_fn():
    return None


def exercise() -> None:
    x = Alpha()
    x.ping()

    def inner() -> None:
        x = Beta()
        x.ping()

    inner()
    x.ping()

    x = unknown_fn()
    x.ping()

    y = make_alpha()
    y.ping()

    z = Alpha()
    z.nonexistent()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    refs = _ref_fqnames(paths.index_db)
    edges = _call_edges(paths.index_db)

    assert ("models.exercise", "models.Alpha.ping") in edges
    assert ("models.exercise.inner", "models.Beta.ping") in edges
    # Non-class factory and nonexistent method must never fabricate fqnames.
    assert "models.make_alpha.ping" not in refs
    assert "models.Alpha.nonexistent" not in refs

    # Exactly 2 Alpha.ping calls (line 26 and line 33) and 1 Beta.ping (line 30);
    # line 36 after `x = unknown_fn()` must stay unresolved ("x.ping").
    with IndexStore(paths.index_db) as store:
        alpha_lines = [
            r[0]
            for r in store.conn.execute(
                'SELECT line FROM "references" WHERE symbol_fqname = ?',
                ("models.Alpha.ping",),
            ).fetchall()
        ]
        unresolved_ping_lines = [
            r[0]
            for r in store.conn.execute(
                'SELECT line FROM "references" WHERE symbol_fqname = ?',
                ("x.ping",),
            ).fetchall()
        ]
    assert len(alpha_lines) == 2
    assert len(unresolved_ping_lines) == 1
