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

    # Alpha.ping on lines 21, 28 and 34 (line 34 through `make_alpha() -> Alpha`), Beta.ping on
    # line 25; line 31 after `x = unknown_fn()` must stay unresolved ("x.ping").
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
    assert sorted(alpha_lines) == [21, 28, 34]
    assert unresolved_ping_lines == [31]


def test_nested_scopes_reexported_base_and_init_none_assignment(tmp_path: Path) -> None:
    """Nested scopes, re-exported bases, and self.attr = None initializers resolve accurately."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "base.py").write_text(
        """\
class BaseRunner:
    def _emit_init(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "__init__.py").write_text(
        "from .base import BaseRunner\n",
        encoding="utf-8",
    )
    (repo / "store.py").write_text(
        """\
class EntityStore:
    def upsert(self, item: str) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        """\
from typing import Optional
from pkg import BaseRunner
from store import EntityStore


class SubRunner(BaseRunner):
    def run(self) -> None:
        self._emit_init()


class AnnotatedInitNone:
    store: Optional[EntityStore] = None

    def __init__(self) -> None:
        self.store = None

    def run(self) -> None:
        self.store.upsert("a")


class BranchInitNone:
    def __init__(self, flag: bool) -> None:
        if flag:
            self.store = EntityStore()
        else:
            self.store = None

    def run(self) -> None:
        self.store.upsert("b")


class Alpha:
    def ping(self) -> None:
        pass


class Beta:
    def ping(self) -> None:
        pass


class Outer:
    def ping(self) -> None:
        pass

    def outer_method(self) -> None:
        def inner_typed(self: Beta) -> None:
            self.ping()

        def inner_untyped(self) -> None:
            self.ping()

        inner_typed(Beta())
        inner_untyped(object())


def nested_scope_checks() -> None:
    x = Alpha()

    class LocalClass:
        x = Beta()

    fn = lambda x: x.ping()
    x.ping()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)

    assert ("app.SubRunner.run", "pkg.base.BaseRunner._emit_init") in edges
    assert ("app.AnnotatedInitNone.run", "store.EntityStore.upsert") in edges
    assert ("app.BranchInitNone.run", "store.EntityStore.upsert") in edges
    assert ("app.Outer.outer_method.inner_typed", "app.Beta.ping") in edges
    assert ("app.Outer.outer_method.inner_untyped", "app.Outer.ping") not in edges

    # Only `x.ping()` at the end of `nested_scope_checks` resolves to Alpha.ping;
    # neither LocalClass.x = Beta() nor `lambda x: x.ping()` may hijack or inherit it.
    with IndexStore(paths.index_db) as store:
        alpha_callers = store.conn.execute(
            "SELECT caller_fqname FROM call_edges WHERE callee_fqname = 'app.Alpha.ping'"
        ).fetchall()
        beta_callers = store.conn.execute(
            "SELECT caller_fqname FROM call_edges WHERE callee_fqname = 'app.Beta.ping'"
        ).fetchall()
    assert [r[0] for r in alpha_callers] == ["app.nested_scope_checks"]
    assert [r[0] for r in beta_callers] == ["app.Outer.outer_method.inner_typed"]


def test_shadowed_self_attr_typed_splat_and_comprehension_shadowing(tmp_path: Path) -> None:
    """Shadowed self.<attr>, typed *args/**kwargs, and comprehension targets do not leak."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text(
        """\
class EntityStore:
    def upsert(self, item: str) -> None:
        pass


class ConfigStore:
    def get(self, key: str) -> None:
        pass


class Alpha:
    def ping(self) -> None:
        pass


class Outer:
    def __init__(self) -> None:
        self.store = EntityStore()

    def outer_method(self) -> None:
        self.store = EntityStore()

        def inner_shadow(self) -> None:
            self.store.upsert("a")

        fn = lambda self: self.store.upsert("b")

        def inner_closure() -> None:
            self.store.upsert("c")

        inner_shadow(object())
        fn(object())
        inner_closure()


def use_splats(*args: ConfigStore, **kwargs: ConfigStore) -> None:
    kwargs.get("k")


def comp_shadow(items: list[object]) -> None:
    x = Alpha()
    _ = [x.ping() for x in items]
    x.ping()
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)

    assert ("mod.Outer.outer_method.inner_shadow", "mod.EntityStore.upsert") not in edges
    assert ("mod.Outer.outer_method", "mod.EntityStore.upsert") not in edges
    assert ("mod.Outer.outer_method.inner_closure", "mod.EntityStore.upsert") in edges
    assert ("mod.use_splats", "mod.ConfigStore.get") not in edges

    with IndexStore(paths.index_db) as store:
        alpha_refs = store.conn.execute(
            'SELECT line FROM "references" WHERE symbol_fqname = ?',
            ("mod.Alpha.ping",),
        ).fetchall()
    assert len(alpha_refs) == 1


def test_unified_self_attr_alias_rebind_and_unpack_invalidation(tmp_path: Path) -> None:
    """Aliasing self.<attr>, rebinding self, and multi-target unpacking resolve safely."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text(
        """\
class EntityStore:
    def upsert(self, item: str) -> None:
        pass

    def __enter__(self) -> "EntityStore":
        return self

    def __exit__(self, *args: object) -> None:
        pass


def pair() -> tuple[object, object]:
    return (object(), object())


class Outer:
    def __init__(self) -> None:
        self.store = EntityStore()

    def alias_normal(self) -> None:
        s = self.store
        s.upsert("ok")

    def outer_alias_shadow(self) -> None:
        self.store = EntityStore()

        def inner_assign(self) -> None:
            s = self.store
            s.upsert("a")

        def inner_with(self) -> None:
            with self.store as s:
                s.upsert("b")

        fn = lambda self: (s := self.store) and s.upsert("c")

        inner_assign(object())
        inner_with(object())
        fn(object())

    def rebind_self_in_scope(self, other: object) -> None:
        self.store = EntityStore()
        self = other
        self.store.upsert("d")
        s = self.store
        s.upsert("e")


class UnpackOuter:
    def unpack_invalidates_self_attr(self) -> None:
        self.store = EntityStore()
        self.store, other = pair()
        self.store.upsert("f")
""",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)

    assert ("mod.Outer.alias_normal", "mod.EntityStore.upsert") in edges
    assert ("mod.Outer.outer_alias_shadow.inner_assign", "mod.EntityStore.upsert") not in edges
    assert ("mod.Outer.outer_alias_shadow.inner_with", "mod.EntityStore.upsert") not in edges
    assert ("mod.Outer.outer_alias_shadow", "mod.EntityStore.upsert") not in edges
    assert ("mod.Outer.rebind_self_in_scope", "mod.EntityStore.upsert") not in edges
    assert ("mod.UnpackOuter.unpack_invalidates_self_attr", "mod.EntityStore.upsert") not in edges
