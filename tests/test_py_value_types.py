"""Tests for Python declared value-type call resolution and api_hash incremental."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin


def _index_py_unit(tmp_path: Path, files: dict[str, str]):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    unit = IndexUnit(
        unit_id="python:app",
        name="app",
        language="python",
        root_dir=tmp_path,
        files=[tmp_path / rel for rel in files],
    )
    return PythonPlugin().index_unit_tier2(unit)


def _calls_for(res, rel_path: str) -> list[str]:
    return [
        r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == rel_path and r["ref_kind"] == "call"
    ]


_COMMON_TYPES = (
    "class A:\n"
    "    def run(self) -> None:\n"
    "        pass\n"
    "\n"
    "class B:\n"
    "    def run(self) -> None:\n"
    "        pass\n"
    "\n"
    "class Child(A):\n"
    "    def run(self) -> None:\n"
    "        pass\n"
)


def test_pr3_declared_type_shapes_positive(tmp_path: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/models.py": (
            "from functools import cached_property\n"
            "from typing import Optional, Tuple\n"
            "from app.types import A\n"
            "\n"
            "class Manager:\n"
            "    def for_user(self) -> None:\n"
            "        pass\n"
            "\n"
            "class BaseHolder:\n"
            "    base_dep: A\n"
            "\n"
            "class Holder(BaseHolder):\n"
            "    dep: A\n"
            "    fk_dep = models.ForeignKey(A, on_delete=None)\n"
            "    o2o_dep = models.OneToOneField('A', on_delete=None)\n"
            "    objects = Manager()\n"
            "\n"
            "    def __init__(self, d: A) -> None:\n"
            "        self.init_dep = d\n"
            "\n"
            "    @property\n"
            "    def prop_dep(self) -> A:\n"
            "        return self.init_dep\n"
            "\n"
            "    @cached_property\n"
            "    def cached_dep(self) -> Optional[A]:\n"
            "        return self.init_dep\n"
            "\n"
            "    @staticmethod\n"
            "    def make_static() -> A | None:\n"
            "        return None\n"
            "\n"
            "    @classmethod\n"
            "    def make_cls(cls) -> 'A':\n"
            "        return cls.dep\n"
            "\n"
            "def get_a() -> A:\n"
            "    return A()\n"
            "\n"
            "def get_pair() -> Tuple[A, bool]:\n"
            "    return A(), True\n"
        ),
        "app/use.py": (
            "from app.models import Holder, get_a, get_pair\n"
            "\n"
            "def use_all(h: Holder) -> None:\n"
            "    h.dep.run()\n"
            "    h.base_dep.run()\n"
            "    h.fk_dep.run()\n"
            "    h.o2o_dep.run()\n"
            "    h.init_dep.run()\n"
            "    h.prop_dep.run()\n"
            "    h.cached_dep.run()\n"
            "    Holder.objects.for_user()\n"
            "    p = get_a()\n"
            "    p.run()\n"
            "    s = Holder.make_static()\n"
            "    s.run()\n"
            "    c = Holder.make_cls()\n"
            "    c.run()\n"
            "    if w := get_a():\n"
            "        w.run()\n"
            "    first, rw = get_pair()\n"
            "    first.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert calls.count("app.types.A.run") == 12
    assert "app.models.Manager.for_user" in calls


def test_section6_lookalikes_and_left_out_shapes_stay_unresolved(tmp_path: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from external_pkg import Ext\n"
            "from app.types import A, B, Child\n"
            "\n"
            "def custom_dec(fn):\n"
            "    return fn\n"
            "\n"
            "def make_union() -> A | B:\n"
            "    return A()\n"
            "\n"
            "@custom_dec\n"
            "def make_decorated() -> A:\n"
            "    return A()\n"
            "\n"
            "async def make_async() -> A:\n"
            "    return A()\n"
            "\n"
            "def make_pair() -> tuple[A, B]:\n"
            "    return A(), B()\n"
            "\n"
            "def make_list() -> list[A]:\n"
            "    return [A()]\n"
            "\n"
            "def make_obj():\n"
            "    return object()\n"
            "\n"
            "class M:\n"
            "    objects = make_obj()\n"
            "\n"
            "class Holder:\n"
            "    dep: A\n"
            "    def swap(self) -> None:\n"
            "        self.dep = B()\n"
            "\n"
            "class CleanHolder:\n"
            "    dep: A\n"
            "\n"
            "class E(Ext, CleanHolder):\n"
            "    pass\n"
            "\n"
            "class Sub(A):\n"
            "    def run(self) -> None:\n"
            "        super().run()\n"
            "\n"
            "def use_lookalikes(h: CleanHolder, h_mut: Holder, e: E, M_param) -> None:\n"
            "    u = make_union()\n"
            "    u.run()\n"
            "    d = make_decorated()\n"
            "    d.run()\n"
            "    asy = make_async()\n"
            "    asy.run()\n"
            "    first, second = make_pair()\n"
            "    second.run()\n"
            "    M.objects.for_user()\n"
            "    M_param.objects.for_user()\n"
            "    e.dep.run()\n"
            "    a = h.dep\n"
            "    if isinstance(a, Child):\n"
            "        a.run()\n"
            "    h.dep = B()\n"
            "    h.dep.run()\n"
            "    h_mut.dep.run()\n"
            "    xs = make_list()\n"
            "    xs.run()\n"
            "    A().run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert "app.types.A.run" not in calls
    assert "app.types.B.run" not in calls
    assert "app.types.Child.run" not in calls
    assert "u.run" in calls
    assert "d.run" in calls
    assert "asy.run" in calls
    assert "second.run" in calls
    assert "e.dep.run" in calls
    assert "a.run" in calls
    assert "h.dep.run" in calls
    assert "h_mut.dep.run" in calls
    assert "xs.run" in calls
    assert "A().run" in calls
    assert "super().run" in calls


def test_reassigned_typed_param_and_local_return_unknown(tmp_path: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A\n"
            "\n"
            "def unknown_fn():\n"
            "    return object()\n"
            "\n"
            "def get_a() -> A:\n"
            "    return A()\n"
            "\n"
            "def param_reassigned(v: A, cond: bool) -> None:\n"
            "    if cond:\n"
            "        v = unknown_fn()\n"
            "    v.run()\n"
            "\n"
            "def local_typed_reassigned(cond: bool) -> None:\n"
            "    v: A = get_a()\n"
            "    if cond:\n"
            "        v = unknown_fn()\n"
            "    v.run()\n"
            "\n"
            "def local_inferred_reassigned() -> None:\n"
            "    w = get_a()\n"
            "    w = unknown_fn()\n"
            "    w.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert "app.types.A.run" not in calls
    assert "v.run" in calls
    assert "w.run" in calls


def test_review_8_python_cases_p02_to_p11(tmp_path: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/mod_a.py": _COMMON_TYPES,
        "app/mod_b.py": "class B:\n    def run(self) -> None:\n        pass\n",
        "app/cases.py": (
            "from app.mod_a import A, B, Child\n"
            "\n"
            "COND = True\n"
            "if COND:\n"
            "    from app.mod_a import A as T\n"
            "else:\n"
            "    from app.mod_b import B as T\n"
            "\n"
            "class BaseHolder:\n"
            "    def __init__(self, dep: A) -> None:\n"
            "        self.dep = dep\n"
            "\n"
            "# p02: subclass without __init__ reassigning inherited field\n"
            "class SubHolder(BaseHolder):\n"
            "    def swap(self) -> None:\n"
            "        self.dep = B()\n"
            "\n"
            "# p03: reassigned __init__ param\n"
            "class ReassignedParamHolder:\n"
            "    def __init__(self, d: A) -> None:\n"
            "        d = B()\n"
            "        self.dep = d\n"
            "\n"
            "# p04: class-annotated field reassigned\n"
            "class AnnotatedMutHolder:\n"
            "    dep: A\n"
            "    def swap(self) -> None:\n"
            "        self.dep = B()\n"
            "\n"
            "class CleanHolder:\n"
            "    dep: A\n"
            "\n"
            "def make_a() -> A:\n"
            "    return A()\n"
            "\n"
            "def check_p02(sub: SubHolder) -> None:\n"
            "    sub.dep.run()\n"
            "\n"
            "def check_p03(h: ReassignedParamHolder) -> None:\n"
            "    h.dep.run()\n"
            "\n"
            "def check_p04(h: AnnotatedMutHolder) -> None:\n"
            "    h.dep.run()\n"
            "\n"
            "# p05: shadowed class in ctor_chain\n"
            "def check_p05(A) -> None:\n"
            "    A().run()\n"
            "\n"
            "# p06: module-level attr reassignment\n"
            "mod_h: CleanHolder = CleanHolder()\n"
            "mod_h.dep = B()\n"
            "mod_h.dep.run()\n"
            "\n"
            "# p07: walrus in isinstance\n"
            "def check_p07() -> None:\n"
            "    if isinstance(x := make_a(), Child):\n"
            "        x.run()\n"
            "\n"
            "# p10: conditional import\n"
            "def check_p10(x: T) -> None:\n"
            "    x.run()\n"
            "\n"
            "# p11: setattr monkeypatching\n"
            "def check_p11(h: CleanHolder) -> None:\n"
            "    setattr(h, 'dep', B())\n"
            "    h.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/cases.py")
    assert "app.mod_a.A.run" not in calls
    assert "app.mod_b.B.run" not in calls
    assert "sub.dep.run" in calls
    assert "h.dep.run" in calls
    assert "A().run" in calls
    assert "mod_h.dep.run" in calls
    assert calls.count("x.run") == 2


def test_fastapi_login_safety_routes_stay_public(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "auth.py").write_text(
        "class AuthService:\n"
        "    def verify(self, req) -> None:\n"
        "        pass\n"
        "    def try_user(self, req):\n"
        "        return None\n",
        encoding="utf-8",
    )
    (repo / "app" / "routes.py").write_text(
        "from fastapi import FastAPI, Request\n"
        "from app.auth import AuthService\n"
        "\n"
        "app = FastAPI()\n"
        "\n"
        "class Opts:\n"
        "    strict: bool\n"
        "\n"
        "class Controller:\n"
        "    auth: AuthService\n"
        "\n"
        "    def register(self, opts: Opts) -> None:\n"
        "        @app.get('/public-cond')\n"
        "        def public_cond(req: Request):\n"
        "            if opts.strict:\n"
        "                self.auth.verify(req)\n"
        "            return {'ok': True}\n"
        "\n"
        "        @app.get('/public-try')\n"
        "        def public_try(req: Request):\n"
        "            user = self.auth.try_user(req)\n"
        "            return {'user': user}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(db_path, read_only=True) as store:
        eps = store.get_entrypoint_records()
        refs = [
            r["symbol_fqname"] for r in store.query_dicts('SELECT symbol_fqname FROM "references"')
        ]
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/public-cond"]["auth_status"] != "protected"
    assert by_route["/public-try"]["auth_status"] != "protected"
    assert "app.auth.AuthService.verify" in refs
    assert "app.auth.AuthService.try_user" in refs


def test_incremental_plain_widens_on_surface_change_and_skips_body_edit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "types.py").write_text(_COMMON_TYPES, encoding="utf-8")
    (repo / "app" / "provider.py").write_text(
        "from app.types import A, B\n\ndef plain() -> A:\n    return A()\n",
        encoding="utf-8",
    )
    (repo / "app" / "consumer.py").write_text(
        "from app.provider import plain\n\ndef go() -> None:\n    p = plain()\n    p.run()\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(db_path, read_only=True) as store:
        calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("app/consumer.py",),
            )
        ]
    assert "app.types.A.run" in calls

    # 1. Body-only edit in provider.py should NOT re-read consumer.py
    (repo / "app" / "provider.py").write_text(
        "from app.types import A, B\n\ndef plain() -> A:\n    inst = A()\n    return inst\n",
        encoding="utf-8",
    )
    extracted_paths: list[str] = []
    orig_extract = PythonPlugin.extract_definitions

    def spy_extract(self, unit: IndexUnit):
        extracted_paths.extend(p.name for p in unit.files)
        return orig_extract(self, unit)

    with patch.object(PythonPlugin, "extract_definitions", spy_extract):
        run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    assert "provider.py" in extracted_paths
    assert "consumer.py" not in extracted_paths

    # 2. Return type change in provider.py (A -> B) MUST widen to consumer.py
    (repo / "app" / "provider.py").write_text(
        "from app.types import A, B\n\ndef plain() -> B:\n    return B()\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    with IndexStore(db_path, read_only=True) as store:
        incr_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("app/consumer.py",),
            )
        ]

    full_cache = tmp_path / "full_cache"
    run_index(repo, offline=True, tier2_only=True, force_full=True, cache_dir=full_cache)
    full_db = RepoCachePaths.from_repo(repo, cache_dir_override=full_cache).index_db
    with IndexStore(full_db, read_only=True) as store:
        full_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("app/consumer.py",),
            )
        ]

    assert "app.types.B.run" in incr_calls
    assert "app.types.A.run" not in incr_calls
    assert incr_calls == full_calls


def test_py_api_signature_hash_surface_categories() -> None:
    plugin = PythonPlugin()
    base_src = (
        "from app.types import A, B\n"
        "__all__ = ['Holder', 'plain']\n"
        "\n"
        "class Holder(BaseA):\n"
        "    dep: A\n"
        "    fk = models.ForeignKey(A, on_delete=None)\n"
        "    def __init__(self, x: A) -> None:\n"
        "        self.x = x\n"
        "    def work(self) -> A:\n"
        "        y = 1\n"
        "        return self.x\n"
        "\n"
        "def plain(p: A) -> A:\n"
        "    z = 1\n"
        "    return p\n"
    )
    h_base = plugin.api_signature_hash("app/m.py", base_src.encode())
    assert h_base is not None

    # Body-only edit must keep the exact same api_signature_hash
    body_edit = base_src.replace("y = 1", "y = 2").replace("z = 1", "z = 2 + 3")
    assert plugin.api_signature_hash("app/m.py", body_edit.encode()) == h_base

    # Each surface category edit must change api_signature_hash
    surface_edits = [
        base_src.replace("from app.types import A, B", "from app.types import A, B, Child"),
        base_src.replace("__all__ = ['Holder', 'plain']", "__all__ = ['Holder']"),
        base_src.replace("class Holder(BaseA):", "class Holder(BaseB):"),
        base_src.replace("dep: A", "dep: B"),
        base_src.replace("models.ForeignKey(A,", "models.ForeignKey(B,"),
        base_src.replace("def __init__(self, x: A)", "def __init__(self, x: B)"),
        base_src.replace("self.x = x", "self.y = x"),
        base_src.replace("def plain(p: A) -> A:", "def plain(p: A) -> B:"),
    ]
    for edited in surface_edits:
        assert plugin.api_signature_hash("app/m.py", edited.encode()) != h_base


def test_walrus_rebind_and_pattern_target_reassignment(tmp_path: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/mod_a.py": _COMMON_TYPES,
        "app/cases.py": (
            "from app.mod_a import A\n"
            "\n"
            "class Holder:\n"
            "    dep: A\n"
            "\n"
            "def unknown_fn():\n"
            "    return None\n"
            "\n"
            "def check_walrus_param(w: A) -> None:\n"
            "    if w := unknown_fn():\n"
            "        w.run()\n"
            "\n"
            "def check_walrus_local() -> None:\n"
            "    w = A()\n"
            "    if w := unknown_fn():\n"
            "        w.run()\n"
            "\n"
            "def check_with_and_splat(h: Holder, s: Holder, ctx, items) -> None:\n"
            "    for _ in items:\n"
            "        h.dep.run()\n"
            "        s.dep.run()\n"
            "    with ctx() as h:\n"
            "        pass\n"
            "    _, *s = items\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/cases.py")
    assert "app.mod_a.A.run" not in calls
    assert calls.count("w.run") == 2
    assert "h.dep.run" in calls
    assert "s.dep.run" in calls


_UNSAFE_VALUE_TYPE_CASES = {
    "mro_first_base_unknown": (
        "from m import A,B\n"
        "def mk(): return B()\n"
        "class P1:\n"
        "    dep = mk()\n"
        "class P2:\n"
        "    dep: A\n"
        "class H(P1,P2): pass\n"
        "def f(h: H):\n"
        "    h.dep.run()\n"
    ),
    "init_mro": (
        "from m import A,B\n"
        "class P1:\n"
        "    def __init__(self, x): self.dep = x\n"
        "class P2:\n"
        "    dep: A\n"
        "class H(P1,P2): pass\n"
        "def f(h: H):\n"
        "    h.dep.run()\n"
    ),
    "cond_member": (
        "from m import A,B\n"
        "import sys\n"
        "class P:\n"
        "    dep: A\n"
        "class H(P):\n"
        "    if sys.argv:\n"
        "        dep = B()\n"
        "def f(h: H):\n"
        "    h.dep.run()\n"
    ),
    "other_self": (
        "from m import A,B\n"
        "class H:\n"
        "    def __init__(me, d: A):\n"
        "        me.dep = B()\n"
        "class G(H):\n"
        "    pass\n"
        "class P:\n"
        "    dep: A\n"
        "class Z(H,P): pass\n"
        "def f(z: Z):\n"
        "    z.dep.run()\n"
    ),
    "cond_def": (
        "from m import A,B\n"
        "import sys\n"
        "def mk() -> A: return A()\n"
        "if sys.argv:\n"
        "    def mk() -> B: return B()\n"
        "def f():\n"
        "    y = mk()\n"
        "    y.run()\n"
    ),
    "match": (
        "from m import A,C\n"
        "def mk() -> A: return A()\n"
        "def f():\n"
        "    y = mk()\n"
        "    match y:\n"
        "        case C():\n"
        "            y.run()\n"
    ),
    "global_del": (
        "from m import A,B\n"
        "class H:\n"
        "    dep: A\n"
        "def f(h: H, o):\n"
        "    del h.dep\n"
        "    o.patch(h)\n"
        "    h.dep.run()\n"
    ),
}


@pytest.mark.parametrize("name", sorted(_UNSAFE_VALUE_TYPE_CASES))
def test_value_whose_type_can_change_is_never_linked(tmp_path: Path, name: str) -> None:
    """Unclear parents, conditional members or definitions, ``match`` and ``del`` link nothing."""
    files = {
        "m.py": (
            "class A:\n    def run(self): pass\n"
            "class B:\n    def run(self): pass\n"
            "class C(A):\n    def run(self): pass\n"
        ),
        "app.py": _UNSAFE_VALUE_TYPE_CASES[name],
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    runs = [c for c in _calls_for(res, "app.py") if c.endswith(".run")]
    assert len(runs) == 1
    assert not runs[0].startswith("m.")


def test_agreeing_parents_still_give_the_type(tmp_path: Path) -> None:
    """Parents that declare the same class keep the link, and an unrelated parent is ignored."""
    files = {
        "m.py": "class A:\n    def run(self): pass\n",
        "app.py": (
            "from m import A\n"
            "class P1:\n    dep: A\n"
            "class P2:\n    dep: A\n"
            "class Q:\n    other = 1\n"
            "class H(Q, P1, P2): pass\n"
            "def f(h: H):\n    h.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    assert "m.A.run" in _calls_for(res, "app.py")


def test_external_ancestor_before_sibling_base_keeps_attr_unresolved(tmp_path: Path) -> None:
    """An external base on an earlier parent may bind the attr, so later bases cannot win."""
    files = {
        "m.py": "class Dep:\n    def run(self): pass\n",
        "app.py": (
            "from ext import LibMixin\n"
            "from m import Dep\n"
            "class A(LibMixin): pass\n"
            "class B:\n    dep: Dep\n"
            "class Sub(A, B): pass\n"
            "def f(s: Sub):\n    s.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    assert "m.Dep.run" not in _calls_for(res, "app.py")


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("class K:\n    dep: A\n", "class K:\n    if FLAG:\n        dep: A\n"),
        (
            "class K:\n    def __init__(self, d: A):\n        self.dep = d\n",
            "class K:\n    def __init__(self, d: A):\n"
            "        d, n = B(), 1\n        self.dep = d\n",
        ),
        ("def mk() -> A: ...\n", "def mk() -> A: ...\nif FLAG:\n    mk = other\n"),
        (
            "class K:\n    dep: A\n    def go(self): pass\n",
            "class K:\n    dep: A\n    def go(self):\n        del self.dep\n",
        ),
    ],
)
def test_api_hash_changes_when_a_binding_becomes_unclear(before: str, after: str) -> None:
    """Files that use the type are read again when the binding stops being certain."""
    plugin = PythonPlugin()
    assert plugin.api_signature_hash("k.py", before.encode()) != plugin.api_signature_hash(
        "k.py", after.encode()
    )


def test_import_pkg_and_pkg_sub_keeps_pkg_links(tmp_path: Path) -> None:
    """Importing both ``pkg`` and ``pkg.sub`` does not mark ``pkg`` as conflicting."""
    files = {
        "svc/__init__.py": "",
        "svc/pkg/__init__.py": "def helper(): pass\nclass Model:\n    def run(self): pass\n",
        "svc/pkg/sub.py": "def sub_fn(): pass\n",
        "svc/app.py": (
            "import svc.pkg\n"
            "import svc.pkg.sub\n"
            "def f(m: svc.pkg.Model):\n"
            "    svc.pkg.helper()\n"
            "    svc.pkg.sub.sub_fn()\n"
            "    m.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "svc/app.py")
    assert "svc.pkg.helper" in calls
    assert "svc.pkg.sub.sub_fn" in calls
    assert "svc.pkg.Model.run" in calls


def test_three_function_level_conflicting_imports_stay_unlinked(tmp_path: Path) -> None:
    """A name popped on a second function-level import is not re-added by a third."""
    files = {
        "a.py": "def fn(): pass\n",
        "b.py": "def fn(): pass\n",
        "c.py": "def fn(): pass\n",
        "app.py": (
            "def f1():\n    from a import fn\n"
            "def f2():\n    from b import fn\n"
            "def f3():\n    from c import fn\n"
            "def caller():\n    fn()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app.py")
    assert "a.fn" not in calls
    assert "b.fn" not in calls
    assert "c.fn" not in calls


@pytest.mark.parametrize(
    "body",
    [
        "        self.dep = dep\n        self.dep, _ = make_pair()\n",
        "        self.dep = dep\n        for self.dep in items:\n            pass\n",
        "        dep, _ = make_pair()\n        self.dep = dep\n",
        "        self.dep = dep\n        with make_ctx() as self.dep:\n            pass\n",
        "        self.dep = dep\n        self.dep, *rest = make_pair()\n",
        "        self.dep = dep\n        *self.dep, rest = make_pair()\n",
        "        dep, *rest = make_pair()\n        self.dep = dep\n",
        "        self.dep = dep\n        self.dep += other\n",
        "        dep += other\n        self.dep = dep\n",
        "        self.dep = dep\n        del self.dep\n",
        "        self.dep = dep\n        del self.dep, other\n",
        "        self.dep = dep\n        del (self.dep, other)\n",
        "        self.dep = dep\n        del [self.dep]\n",
        "        self.dep = dep\n        del (self.dep)\n",
        "        self.dep = dep\n        (self.dep) = B()\n",
        "        del (dep)\n        self.dep = dep\n",
        "        (dep) = B()\n        self.dep = dep\n",
        "        if (dep := make_b()):\n            self.dep = dep\n",
        "        for dep in items:\n            self.dep = dep\n",
        (
            "        if other:\n            self.dep, _ = make_pair()\n"
            "        else:\n            self.dep = dep\n"
        ),
        (
            "        if other:\n            self.dep = B()\n"
            "        else:\n            self.dep = dep\n"
        ),
    ],
    ids=[
        "self_attr_tuple",
        "self_attr_for",
        "param_tuple",
        "self_attr_with",
        "self_attr_starred_head",
        "self_attr_starred_splat",
        "param_starred",
        "self_attr_augassign",
        "param_augassign",
        "self_attr_del",
        "self_attr_del_expr_list",
        "self_attr_del_tuple",
        "self_attr_del_list",
        "self_attr_del_paren",
        "self_attr_assign_paren",
        "param_del_paren",
        "param_assign_paren",
        "param_walrus",
        "param_for_loop",
        "branch_clear_then_plain",
        "branch_conflict_then_plain",
    ],
)
def test_self_attr_rebound_forms_become_unknown(tmp_path: Path, body: str) -> None:
    """Reassigning ``self.dep`` or its source param via non-plain forms clears its type."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A, B\n"
            "\n"
            "def make_pair() -> tuple[B, int]:\n"
            "    return B(), 1\n"
            "\n"
            "def make_b() -> B:\n"
            "    return B()\n"
            "\n"
            "def make_ctx():\n"
            "    return None\n"
            "\n"
            "class Box:\n"
            "    def __init__(self, dep: A, items, other) -> None:\n"
            f"{body}"
            "\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert "app.types.A.run" not in calls
    assert "app.types.B.run" not in calls
    assert "self.dep.run" in calls


def test_self_attr_honest_plain_and_same_type_keep_link(tmp_path: Path) -> None:
    """A single plain assignment or two assignments of the same type in __init__ keep the link."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A\n"
            "\n"
            "class Single:\n"
            "    def __init__(self, dep: A) -> None:\n"
            "        self.dep = dep\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
            "\n"
            "class TwiceSame:\n"
            "    def __init__(self, dep: A, flag: bool) -> None:\n"
            "        self.dep = dep\n"
            "        if flag:\n"
            "            self.dep = A()\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert calls.count("app.types.A.run") == 2


def test_self_attr_mutated_in_other_method_clears_link(tmp_path: Path) -> None:
    """Mutating self.dep in another method invalidates its __init__ type."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A, B\n"
            "\n"
            "class Box:\n"
            "    def __init__(self, dep: A) -> None:\n"
            "        self.dep = dep\n"
            "    def swap(self) -> None:\n"
            "        self.dep = B()\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert "app.types.A.run" not in calls
    assert "app.types.B.run" not in calls
    assert "self.dep.run" in calls


def test_self_attr_none_and_chained_none_in_close_keep_link(tmp_path: Path) -> None:
    """None and chained None in close() act as placeholders and keep __init__ links."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A, B\n"
            "\n"
            "class SingleClose:\n"
            "    def __init__(self, dep: A) -> None:\n"
            "        self.dep = dep\n"
            "    def close(self) -> None:\n"
            "        self.dep = None\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
            "\n"
            "class ChainedClose:\n"
            "    def __init__(self, dep: A, other: B) -> None:\n"
            "        self.dep = dep\n"
            "        self.other = other\n"
            "    def close(self) -> None:\n"
            "        self.dep = self.other = None\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
            "        self.other.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert calls.count("app.types.A.run") == 2
    assert calls.count("app.types.B.run") == 1


def test_self_attr_flat_unpack_same_type_keeps_link(tmp_path: Path) -> None:
    """Flat tuple/list unpacks with matching literal RHS keep same-type links."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A, B\n"
            "\n"
            "class TupleSame:\n"
            "    def __init__(self, a: A, k: B) -> None:\n"
            "        self.dep, self.k = a, k\n"
            "    def update(self, a: A, k: B) -> None:\n"
            "        self.dep, self.k = a, k\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
            "        self.k.run()\n"
            "\n"
            "class ListSame:\n"
            "    def __init__(self, a: A, k: B) -> None:\n"
            "        [self.dep, self.k] = [a, k]\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
            "        self.k.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert calls.count("app.types.A.run") == 2
    assert calls.count("app.types.B.run") == 2


@pytest.mark.parametrize(
    "swap_body",
    [
        "        self.dep, self.k = b, k\n",
        "        self.dep, self.k = pair()\n",
        "        self.dep, *rest = a, k\n",
        "        self.dep, self.k = a, *items\n",
        "        self.dep = B()\n",
        "        self.dep = unknown()\n",
        "        del self.dep\n",
        "        self.dep += other\n",
        "        for self.dep in items:\n            pass\n",
    ],
    ids=[
        "tuple_diff_type",
        "tuple_call_unpack",
        "tuple_starred_lhs",
        "tuple_starred_rhs",
        "swap_b",
        "swap_unknown",
        "swap_del",
        "swap_augassign",
        "swap_for",
    ],
)
def test_self_attr_swap_and_unsafe_unpack_clear_link(tmp_path: Path, swap_body: str) -> None:
    """Unsafe unpacks and rebinding/mutating forms in swap() clear self.dep's link."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A, B\n"
            "\n"
            "def pair():\n"
            "    return B(), B()\n"
            "\n"
            "def unknown():\n"
            "    return None\n"
            "\n"
            "class Box:\n"
            "    def __init__(self, a: A, k: B) -> None:\n"
            "        self.dep, self.k = a, k\n"
            "    def swap(self, a: A, b: B, k: B, items, other) -> None:\n"
            f"{swap_body}"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert "app.types.A.run" not in calls
    assert "app.types.B.run" not in calls
    assert "self.dep.run" in calls


def test_class_body_augassign_and_module_rebind_scoping(tmp_path: Path) -> None:
    """Class-body x += 1 does not leak to module x; module-level del x invalidates earlier fns."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A\n"
            "\n"
            "x: A = A()\n"
            "y: A = A()\n"
            "\n"
            "class C:\n"
            "    x = 0\n"
            "    x += 1\n"
            "\n"
            "def keep_x() -> None:\n"
            "    x.run()\n"
            "\n"
            "del y\n"
            "\n"
            "def drop_y() -> None:\n"
            "    y.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert calls.count("app.types.A.run") == 1
    assert "y.run" in calls


@pytest.mark.parametrize(
    ("body", "expected_cls"),
    [
        ("        self.dep = None\n        self.dep = A()\n", "app.types.A.run"),
        ("        self.dep = A()\n        self.dep = None\n", "app.types.A.run"),
        (
            (
                "        if flag:\n            self.dep = None\n"
                "        else:\n            self.dep = A()\n"
            ),
            "app.types.A.run",
        ),
        (
            (
                "        if flag:\n            self.dep = A()\n"
                "        else:\n            self.dep = None\n"
            ),
            "app.types.A.run",
        ),
        ("        self.dep = None\n        self.dep = A()\n        self.dep = B()\n", None),
        (
            "        self.dep = None\n        self.dep, _ = make_pair()\n        self.dep = A()\n",
            None,
        ),
    ],
    ids=[
        "none_then_typed",
        "typed_then_none",
        "if_none_else_typed",
        "if_typed_else_none",
        "none_then_typed_then_different",
        "none_then_unpack_then_typed",
    ],
)
def test_init_none_literal_placeholder_symmetry(
    tmp_path: Path, body: str, expected_cls: str | None
) -> None:
    """None literal in __init__ is a placeholder, while conflicts and unpacks poison."""
    files = {
        "app/__init__.py": "",
        "app/types.py": _COMMON_TYPES,
        "app/use.py": (
            "from app.types import A, B\n"
            "\n"
            "def make_pair() -> tuple[B, int]:\n"
            "    return B(), 1\n"
            "\n"
            "class Box:\n"
            "    def __init__(self, flag: bool) -> None:\n"
            f"{body}"
            "\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    if expected_cls is None:
        assert "app.types.A.run" not in calls
        assert "app.types.B.run" not in calls
        assert "self.dep.run" in calls
    else:
        assert expected_cls in calls


def test_class_annotation_replaced_by_init_subclass_or_kept_on_none(tmp_path: Path) -> None:
    """Class annotation is replaced by __init__ subclass value and preserved on None."""
    files = {
        "app/__init__.py": "",
        "app/types.py": (
            "class Base:\n"
            "    def run(self) -> None:\n"
            "        pass\n"
            "\n"
            "class Impl(Base):\n"
            "    def run(self) -> None:\n"
            "        pass\n"
        ),
        "app/use.py": (
            "from typing import Optional\n"
            "from app.types import Base, Impl\n"
            "\n"
            "class SubOverride:\n"
            "    dep: Base\n"
            "    def __init__(self) -> None:\n"
            "        self.dep = Impl()\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
            "\n"
            "class KeepOnNone:\n"
            "    dep: Optional[Base] = None\n"
            "    def __init__(self) -> None:\n"
            "        self.dep = None\n"
            "    def go(self) -> None:\n"
            "        self.dep.run()\n"
        ),
    }
    res = _index_py_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "app/use.py")
    assert "app.types.Impl.run" in calls
    assert "app.types.Base.run" in calls
