"""Tests for linking Python plain (bare) decorators to their target functions/classes."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.blast_radius import compute_single_target_blast_radius
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.query import query_refs
from arch_indexer.reach import query_reach


def _index_repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, RepoCachePaths]:
    repo = tmp_path / "repo"
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    assert rc in (0, 2)
    return repo, RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)


def _call_edges(cache_paths: RepoCachePaths) -> list[dict]:
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        return store.get_call_edge_records()


def test_bare_decorator_same_file_and_dedup(tmp_path: Path) -> None:
    """Same-file bare decorator creates one call edge, and refs/reach/blast_radius list it once."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/views.py": (
                "from fastapi import FastAPI\n\n"
                "app = FastAPI()\n\n"
                "def admins_only(fn):\n"
                "    return fn\n\n"
                "@admins_only\n"
                "def admin_panel():\n"
                "    return 'ok'\n\n"
                "@app.get('/nested')\n"
                "def nested_route():\n"
                "    @admins_only\n"
                "    def inner():\n"
                "        return 'ok'\n"
                "    return inner()\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    dec_edges = [
        e
        for e in edges
        if e["callee_fqname"] == "app.views.admins_only" and e["file_path"] == "app/views.py"
    ]
    assert dec_edges == [
        {
            "caller_fqname": "app.views.<module>",
            "callee_fqname": "app.views.admins_only",
            "file_path": "app/views.py",
            "line": 8,
            "edge_kind": "call",
        },
        {
            "caller_fqname": "app.views.nested_route",
            "callee_fqname": "app.views.admins_only",
            "file_path": "app/views.py",
            "line": 14,
            "edge_kind": "call",
        },
    ]

    with IndexStore(cache_paths.index_db, read_only=True) as store:
        ref_rows, ref_total = query_refs(store.conn, "app.views.admins_only", kind="call")
        assert ref_total == 2
        assert [(r["line"], r["caller"]) for r in ref_rows] == [
            (8, None),
            (14, "app.views.nested_route"),
        ]

        reach = query_reach(store.conn, "app.views.admins_only")
        assert [c["entrypoint"]["symbol_fqname"] for c in reach["chains"]] == [
            "app.views.nested_route"
        ]

        graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
        blast = compute_single_target_blast_radius(store.conn, graph, "app.views.admins_only")
        assert sorted(s["fqname"] for s in blast["impacted_symbols"]) == [
            "app.views.<module>",
            "app.views.admins_only",
            "app.views.nested_route",
        ]


def test_bare_decorator_imported_by_name(tmp_path: Path) -> None:
    """Bare decorator imported by name links to the imported function."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/auth.py": "def admins_only(fn):\n    return fn\n",
            "app/views.py": (
                "from app.auth import admins_only\n\n@admins_only\ndef secret():\n    return 1\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    assert any(
        e["caller_fqname"] == "app.views.<module>"
        and e["callee_fqname"] == "app.auth.admins_only"
        and e["file_path"] == "app/views.py"
        and e["line"] == 3
        and e["edge_kind"] == "call"
        for e in edges
    )


def test_bare_decorator_module_alias(tmp_path: Path) -> None:
    """Bare decorator accessed through a module alias links to the target function."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/auth.py": "def admins_only(fn):\n    return fn\n",
            "app/views.py": (
                "import app.auth as auth_mod\n\n"
                "@auth_mod.admins_only\n"
                "def secret():\n"
                "    return 1\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    assert any(
        e["caller_fqname"] == "app.views.<module>"
        and e["callee_fqname"] == "app.auth.admins_only"
        and e["file_path"] == "app/views.py"
        and e["line"] == 3
        and e["edge_kind"] == "call"
        for e in edges
    )


def test_bare_decorator_reexported_by_package_init(tmp_path: Path) -> None:
    """Bare decorator re-exported by __init__.py links to its defining module."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/auth/__init__.py": "from .decorators import admins_only\n",
            "app/auth/decorators.py": "def admins_only(fn):\n    return fn\n",
            "app/views_a.py": (
                "from app.auth import admins_only\n\n@admins_only\ndef view_a():\n    return 1\n"
            ),
            "app/views_b.py": (
                "import app.auth as auth_pkg\n\n"
                "@auth_pkg.admins_only\n"
                "def view_b():\n"
                "    return 2\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    assert any(
        e["caller_fqname"] == "app.views_a.<module>"
        and e["callee_fqname"] == "app.auth.decorators.admins_only"
        and e["file_path"] == "app/views_a.py"
        and e["line"] == 3
        for e in edges
    )
    assert any(
        e["caller_fqname"] == "app.views_b.<module>"
        and e["callee_fqname"] == "app.auth.decorators.admins_only"
        and e["file_path"] == "app/views_b.py"
        and e["line"] == 3
        for e in edges
    )


def test_bare_decorator_stacked_class_and_method(tmp_path: Path) -> None:
    """Stacked decorators, decorated classes, and decorated methods all record call edges."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/decs.py": (
                "def dec_a(fn):\n    return fn\n\n"
                "def dec_b(fn):\n    return fn\n\n"
                "def class_dec(cls):\n    return cls\n\n"
                "def method_dec(fn):\n    return fn\n"
            ),
            "app/views.py": (
                "from app.decs import class_dec, dec_a, dec_b, method_dec\n\n"
                "@dec_a\n"
                "@dec_b\n"
                "def stacked():\n"
                "    return 1\n\n"
                "@class_dec\n"
                "class Handler:\n"
                "    @method_dec\n"
                "    def handle(self):\n"
                "        return 2\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    expected = {
        ("app.views.<module>", "app.decs.dec_a", "app/views.py", 3),
        ("app.views.<module>", "app.decs.dec_b", "app/views.py", 4),
        ("app.views.<module>", "app.decs.class_dec", "app/views.py", 8),
        ("app.views.Handler", "app.decs.method_dec", "app/views.py", 10),
    }
    found = {
        (e["caller_fqname"], e["callee_fqname"], e["file_path"], e["line"])
        for e in edges
        if e["file_path"] == "app/views.py" and e["edge_kind"] == "call"
    }
    assert expected.issubset(found)


def test_bare_decorator_no_link_when_uncertain_or_builtin_or_external(tmp_path: Path) -> None:
    """Uncertain bindings, builtin descriptors, and outside libraries get no project link."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/auth.py": (
                "def admins_only(fn):\n    return fn\n\ndef alt_dec(fn):\n    return fn\n"
            ),
            "app/other.py": (
                "def admins_only(fn):\n    return fn\n\n"
                "def dataclass(cls):\n    return cls\n\n"
                "def property(fn):\n    return fn\n\n"
                "def setter(fn):\n    return fn\n"
            ),
            "app/shadow_param.py": (
                "from app.auth import admins_only\n\n"
                "def outer(admins_only):\n"
                "    @admins_only\n"
                "    def inner():\n"
                "        return 1\n"
                "    return inner\n"
            ),
            "app/shadow_local.py": (
                "from app.auth import admins_only\n\n"
                "def outer():\n"
                "    admins_only = lambda f: f\n"
                "    @admins_only\n"
                "    def inner():\n"
                "        return 1\n"
                "    return inner\n"
            ),
            "app/shadow_nested_class_param.py": (
                "from app.auth import admins_only\n\n"
                "def make_handler(admins_only):\n"
                "    class Handler:\n"
                "        @admins_only\n"
                "        def handle(self):\n"
                "            return 1\n"
                "    return Handler\n"
            ),
            "app/shadow_nested_class_local.py": (
                "from app.auth import admins_only\n\n"
                "def make_handler():\n"
                "    admins_only = lambda f: f\n"
                "    class Handler:\n"
                "        @admins_only\n"
                "        def handle(self):\n"
                "            return 1\n"
                "    return Handler\n"
            ),
            "app/shadow_local_def.py": (
                "from app.auth import admins_only\n\n"
                "def outer():\n"
                "    def admins_only(fn):\n"
                "        return fn\n"
                "    def inner_factory():\n"
                "        @admins_only\n"
                "        def inner():\n"
                "            return 1\n"
                "        return inner\n"
                "    return inner_factory\n"
            ),
            "app/shadow_class_body_def.py": (
                "from app.auth import admins_only\n\n"
                "class Handler:\n"
                "    def admins_only(fn):\n"
                "        return fn\n\n"
                "    @admins_only\n"
                "    def handle(self):\n"
                "        return 1\n"
            ),
            "app/rebound_in_file.py": (
                "from app.auth import admins_only\n\n"
                "@admins_only\n"
                "def view():\n"
                "    return 1\n\n"
                "admins_only = lambda f: f\n"
            ),
            "app/rebound_def.py": (
                "def admins_only(fn):\n    return fn\n\n"
                "admins_only = lambda f: f\n\n"
                "@admins_only\n"
                "def view():\n"
                "    return 1\n"
            ),
            "app/conflicting_imports.py": (
                "if True:\n"
                "    from app.auth import admins_only\n"
                "else:\n"
                "    from app.other import admins_only\n\n"
                "@admins_only\n"
                "def view():\n"
                "    return 1\n"
            ),
            "app/builtins_and_external.py": (
                "from dataclasses import dataclass\n"
                "import functools\n\n"
                "@dataclass\n"
                "class Item:\n"
                "    @property\n"
                "    def x(self):\n"
                "        return 1\n\n"
                "    @x.setter\n"
                "    def x(self, val):\n"
                "        pass\n\n"
                "    @staticmethod\n"
                "    def s():\n"
                "        return 1\n\n"
                "    @classmethod\n"
                "    def c(cls):\n"
                "        return cls\n\n"
                "@functools.lru_cache\n"
                "def cached():\n"
                "    return 1\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        project_symbols = {
            r[0] for r in store.conn.execute("SELECT fqname FROM symbols").fetchall()
        }
    disallowed_files = {
        "app/shadow_param.py",
        "app/shadow_local.py",
        "app/shadow_nested_class_param.py",
        "app/shadow_nested_class_local.py",
        "app/shadow_local_def.py",
        "app/shadow_class_body_def.py",
        "app/rebound_in_file.py",
        "app/rebound_def.py",
        "app/conflicting_imports.py",
        "app/builtins_and_external.py",
    }
    bad = [
        e
        for e in edges
        if e["file_path"] in disallowed_files and e["callee_fqname"] in project_symbols
    ]
    assert bad == []


def test_bare_decorator_sibling_class_method_does_not_shadow(tmp_path: Path) -> None:
    """A method inside a sibling nested class does not shadow the outer imported decorator."""
    repo, cache_paths = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/auth.py": "def admins_only(fn):\n    return fn\n",
            "app/views.py": (
                "from app.auth import admins_only\n\n"
                "def make_handler():\n"
                "    class Other:\n"
                "        def admins_only(self):\n"
                "            return None\n\n"
                "    class Handler:\n"
                "        @admins_only\n"
                "        def handle(self):\n"
                "            return 1\n"
                "    return Handler\n"
            ),
        },
    )
    edges = _call_edges(cache_paths)
    assert any(
        e["caller_fqname"] == "app.views.make_handler"
        and e["callee_fqname"] == "app.auth.admins_only"
        and e["file_path"] == "app/views.py"
        and e["line"] == 9
        and e["edge_kind"] == "call"
        for e in edges
    )
