# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for very long binary expressions (3,000+ terms)."""

from __future__ import annotations

import ast
import sqlite3
import subprocess
from pathlib import Path

import pytest
import tree_sitter_go as tsgo
from tree_sitter import Language, Parser

from arch_indexer.config import RepoCachePaths
from arch_indexer.core import ast_roles
from arch_indexer.core.receiver_types import _parse_python_bindings, _parse_ts_bindings
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.storage.state import _file_content_sha256

_GO_LANG = Language(tsgo.language())
_TERMS = 3000


def _long_add_expr(literal: str = "1") -> str:
    return " + ".join([literal] * _TERMS)


def _source_for_language(lang: str) -> tuple[str, str]:
    expr = _long_add_expr('"a"')
    num_expr = _long_add_expr("1")
    if lang == "python":
        return (
            "big.py",
            f"BIG = {expr}\n\ndef after_long_expr():\n    return 1\n",
        )
    if lang == "typescript":
        return (
            "big.ts",
            f"const big: string = {expr};\n\n"
            "export function after_long_expr(): number {\n  return 1;\n}\n",
        )
    if lang == "javascript":
        return (
            "big.js",
            f"const big = {expr};\n\nexport function after_long_expr() {{\n  return 1;\n}}\n",
        )
    if lang == "go":
        return (
            "main.go",
            f"package main\n\nvar bigExpr = {num_expr}\n\n"
            "func after_long_expr() int {\n\treturn 1\n}\n",
        )
    if lang == "rust":
        return (
            "src/lib.rs",
            f"pub fn big_expr() -> i32 {{\n    let x = {num_expr};\n    x\n}}\n\n"
            "pub fn after_long_expr() -> i32 {\n    1\n}\n",
        )
    if lang == "java":
        return (
            "Big.java",
            f"public class Big {{\n    String s = {expr};\n"
            "    public int after_long_expr() { return 1; }\n}\n",
        )
    if lang == "csharp":
        return (
            "Big.cs",
            f"public class Big {{\n    public string S = {expr};\n"
            "    public int after_long_expr() { return 1; }\n}\n",
        )
    raise ValueError(f"Unsupported language: {lang}")


@pytest.mark.parametrize(
    "lang",
    ["python", "typescript", "javascript", "go", "rust", "java", "csharp"],
)
def test_long_expression_does_not_crash_and_preserves_trailing_function(
    tmp_path: Path, lang: str
) -> None:
    rel_path, src = _source_for_language(lang)
    src_bytes = src.encode("utf-8")

    digest = _file_content_sha256(src_bytes, rel_path)
    assert len(digest) == 64

    if lang == "python":
        sb = _parse_python_bindings(src_bytes)
        assert sb.scopes[0].kind == "module"
    elif lang in ("typescript", "javascript"):
        sb = _parse_ts_bindings(src_bytes, "ts")
        assert sb.scopes[0].kind == "module"
    elif lang == "go":
        repo = tmp_path / "go_repo"
        repo.mkdir()
        (repo / "go.mod").write_text("module example.com/big\n\ngo 1.22\n", encoding="utf-8")
        (repo / rel_path).write_text(src, encoding="utf-8")
        plugin = GoPlugin()
        unit = plugin.detect(repo)[0]
        res = plugin.index_unit_tier2(unit)
        assert res.success is True
        fqnames = {s["fqname"] for s in res.symbols}
        assert "main.after_long_expr" in fqnames
    elif lang == "rust":
        repo = tmp_path / "rust_repo"
        repo.mkdir()
        (repo / "Cargo.toml").write_text(
            '[package]\nname = "big-crate"\nversion = "0.1.0"\n', encoding="utf-8"
        )
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(src, encoding="utf-8")
        cache_dir = repo / ".cache"
        assert run_index(repo, offline=True, cache_dir=cache_dir) in (0, 2)
        db_path = next((cache_dir / "repos").glob("*/index.db"))
        conn = sqlite3.connect(db_path)
        try:
            fqnames = {row[0] for row in conn.execute("SELECT fqname FROM symbols").fetchall()}
        finally:
            conn.close()
        assert "big_crate.after_long_expr" in fqnames


def test_parse_python_bindings_source_order_rebinding_and_nested_scope() -> None:
    src = (
        b"import redis\n"
        b"from httpx import Client as HttpClient\n\n"
        b"client = redis.Redis()\n"
        b"def outer():\n"
        b"    inner_c = HttpClient()\n"
        b"    def inner():\n"
        b"        leaf = redis.Redis()\n"
        b"client = HttpClient()\n"
    )

    sb = _parse_python_bindings(src)
    assert list(sb.imports.items()) == [
        ("redis", "redis"),
        ("HttpClient", "httpx.Client"),
    ]
    assert [(s.kind, s.start_line, s.end_line, s.parent) for s in sb.scopes] == [
        ("module", 1, 10, None),
        ("function", 5, 8, 0),
        ("function", 7, 8, 1),
    ]
    assert sb.scopes[0].bindings == {
        "client": [(4, "redis.Redis"), (9, "httpx.Client")],
    }
    assert sb.scopes[1].bindings == {
        "inner_c": [(6, "httpx.Client")],
    }
    assert sb.scopes[2].bindings == {
        "leaf": [(8, "redis.Redis")],
    }


def test_parse_ts_bindings_source_order_rebinding_and_nested_scope() -> None:
    src = (
        b'import { createClient } from "redis";\n'
        b'import { Pool } from "pg";\n\n'
        b"let client = createClient();\n"
        b"function outer() {\n"
        b"  const pool = new Pool();\n"
        b"  function inner() {\n"
        b"    const nested = createClient();\n"
        b"  }\n"
        b"}\n"
        b"client = new Pool();\n"
    )

    sb = _parse_ts_bindings(src, "ts")
    assert list(sb.imports.items()) == [
        ("createClient", "redis.createClient"),
        ("Pool", "pg.Pool"),
    ]
    assert [(s.kind, s.start_line, s.end_line, s.parent) for s in sb.scopes] == [
        ("module", 1, 12, None),
        ("function", 5, 10, 0),
        ("block", 5, 10, 1),
        ("function", 7, 9, 2),
        ("block", 7, 9, 3),
    ]
    assert sb.scopes[0].bindings == {
        "client": [(4, "redis.createClient"), (11, "pg.Pool")],
    }
    assert sb.scopes[2].bindings == {
        "pool": [(6, "pg.Pool")],
    }
    assert sb.scopes[4].bindings == {
        "nested": [(8, "redis.createClient")],
    }


def test_file_content_sha256_masks_comments_and_module_docstring_only() -> None:
    src_a = (
        b'"""First module docstring."""\n'
        b"# first comment\n"
        b"def greet():\n"
        b'    """Function docstring."""\n'
        b"    return 1\n"
    )
    src_b = (
        b'"""Different module docstring."""\n'
        b"# different comment\n"
        b"def greet():\n"
        b'    """Function docstring."""\n'
        b"    return 1\n"
    )
    src_c = (
        b'"""First module docstring."""\n'
        b"# first comment\n"
        b"def greet():\n"
        b'    """Changed function docstring."""\n'
        b"    return 1\n"
    )

    hash_a = _file_content_sha256(src_a, "mod.py")
    hash_b = _file_content_sha256(src_b, "mod.py")
    hash_c = _file_content_sha256(src_c, "mod.py")

    assert hash_a == hash_b
    assert hash_a != hash_c


def test_flat_children_flattens_binary_expression_without_entering_calls() -> None:
    src = b"package p\nfunc g() { _ = a + b * c - f(x + y) }\n"
    tree = Parser(_GO_LANG).parse(src)

    def _find_first_binary(node):
        if node.type == "binary_expression":
            return node
        for child in node.named_children:
            found = _find_first_binary(child)
            if found is not None:
                return found
        return None

    bin_node = _find_first_binary(tree.root_node)
    assert bin_node is not None
    children = ast_roles.flat_children(bin_node)
    texts = [src[c.start_byte : c.end_byte].decode("utf-8") for c in children]
    assert texts == ["a", "b", "c", "f(x + y)"]
    assert [c.type for c in children] == [
        "identifier",
        "identifier",
        "identifier",
        "call_expression",
    ]


def test_run_index_git_repo_with_long_expression_python_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "big.py").write_text(
        f"BIG = {_long_add_expr('1')}\n\ndef after_big():\n    return 1\n",
        encoding="utf-8",
    )
    (repo / "app" / "ordinary.py").write_text(
        "def ordinary_helper():\n    return 42\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    cache = tmp_path / "cache"
    rc = run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert rc in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(cache_paths.index_db) as store:
        rows = store.conn.execute("SELECT fqname FROM symbols").fetchall()
    fqnames = {row[0] for row in rows}
    assert "app.ordinary.ordinary_helper" in fqnames


def test_go_long_const_and_func_body_expression_does_not_crash(tmp_path: Path) -> None:
    repo = tmp_path / "go_func_repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/bigfn\n\ngo 1.22\n", encoding="utf-8")
    str_expr = _long_add_expr('"a"')
    num_expr = _long_add_expr("1")
    (repo / "main.go").write_text(
        f"package main\n\nconst bigConst = {str_expr}\n\n"
        f"func bigFunc() int {{\n\tx := {num_expr}\n\treturn x\n}}\n\n"
        "func after_long_expr() int {\n\treturn 1\n}\n",
        encoding="utf-8",
    )
    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    assert res.success is True
    fqnames = {s["fqname"] for s in res.symbols}
    assert "main.bigFunc" in fqnames
    assert "main.after_long_expr" in fqnames


def test_csharp_minimal_api_long_expression_does_not_crash(tmp_path: Path) -> None:
    from arch_indexer.plugins.csharp_plugin import CSharpPlugin

    repo = tmp_path / "cs_repo"
    repo.mkdir()
    (repo / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>'
        "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    num_expr = _long_add_expr("1")
    (repo / "Program.cs").write_text(
        f"var builder = WebApplication.CreateBuilder(args);\n"
        f"var app = builder.Build();\n"
        f"var x = {num_expr};\n"
        'app.MapGet("/health", () => "ok");\n'
        "app.Run();\n",
        encoding="utf-8",
    )
    plugin = CSharpPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    assert res.success is True
    assert any(ep.get("route_or_trigger") == "/health" for ep in res.entrypoints)


def test_http_wrappers_long_expression_does_not_crash() -> None:
    from arch_indexer.core.http_wrappers import _extract_object_literal_methods

    str_expr = _long_add_expr('"a"')
    src = (
        f"const big = {str_expr};\nconst api = {{ get: (url: string) => fetch(url) }};\n"
    ).encode()
    methods = _extract_object_literal_methods("api.ts", src)
    assert [m.wrapper_name for m in methods] == ["api.get"]


def test_java_vertx_long_expression_does_not_crash(tmp_path: Path) -> None:
    from arch_indexer.plugins.java_plugin import JavaPlugin

    repo = tmp_path / "java_repo"
    repo.mkdir()
    (repo / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion>"
        "<groupId>com.example</groupId><artifactId>app</artifactId>"
        "<version>1.0.0</version></project>\n",
        encoding="utf-8",
    )
    src_dir = repo / "src" / "main" / "java" / "com" / "example"
    src_dir.mkdir(parents=True)
    num_expr = _long_add_expr("1")
    (src_dir / "Routes.java").write_text(
        "package com.example;\n"
        "import io.vertx.ext.web.Router;\n"
        "public class Routes {\n"
        "  public void register(Router router) {\n"
        f"    int x = {num_expr};\n"
        '    router.get("/ping").handler(ctx -> ctx.end("pong"));\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    plugin = JavaPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    assert res.success is True
    assert any(ep.get("route_or_trigger") == "/ping" for ep in res.entrypoints)


def test_python_ast_parse_sites_handle_recursion_error(tmp_path: Path) -> None:
    from arch_indexer.core.route_rules import (
        _extract_class_path_from_source,
        _extract_decorator_auth,
        _parse_decorator_routes,
    )
    from arch_indexer.plugins.scip_routes import _read_static_string_constant

    num_expr = _long_add_expr("1")
    assert _parse_decorator_routes(f"@get({num_expr})", {"get": "GET"}, (), allow_bare=True) == [
        ("GET", "")
    ]
    assert _extract_decorator_auth([f"@auth({num_expr})"], ("auth",), ()) == ["auth"]

    py_file = tmp_path / "cls.py"
    cls_src = f"class C:\n    big = {num_expr}\n    path = '/ok'\n"
    py_file.write_text(cls_src, encoding="utf-8")
    # Python 3.11's ast.parse raises RecursionError on this snippet; 3.12+ parses it.
    # Either way the call must not raise, and a successful parse must keep the path.
    try:
        ast.parse(cls_src)
        expected_path: str | None = "/ok"
    except RecursionError:
        expected_path = None
    assert _extract_class_path_from_source(tmp_path, "cls.py", 1, 3, "path") == expected_path

    const_file = tmp_path / "consts.py"
    const_file.write_text(f"BIG = {num_expr}\n", encoding="utf-8")
    assert (
        _read_static_string_constant(
            tmp_path,
            {"file_path": "consts.py", "name": "BIG", "start_line": 1, "end_line": 1},
            {},
        )
        is None
    )


def test_enclosing_func_name_and_roles_match_old_walk() -> None:
    import tree_sitter_python as tspython

    from arch_indexer.core.ast_roles import (
        RefRole,
        classify_ast_node,
        classify_ast_roles,
        classify_python_call_qualifiers,
        collect_imported_packages,
    )
    from arch_indexer.facts import extract_facts
    from arch_indexer.plugins.python_plugin import _build_tree_index, _enclosing_func_name

    src = """
import os
from pkg import Helper

@dec_mod(1)
def outer(x: Helper):
    a = lambda y: y.run()

    class InnerCls(Helper):
        @dec_method
        async def amethod(self):
            return self.call()

        @dec_nested
        def nested(self):
            def deepest():
                return x.deep()
            return deepest()

    return a(x)

@dec_async
async def top_async():
    return os.getcwd()

top_lambda = lambda z: z.attr
top_call()
"""
    src_bytes = src.encode("utf-8")
    parser = Parser(Language(tspython.language()))
    tree = parser.parse(src_bytes)
    root = tree.root_node
    tree_index = _build_tree_index(root, src_bytes)
    imported_pkgs = collect_imported_packages(root, "python", src_bytes)

    stack = [root]
    while stack:
        node = stack.pop()
        assert _enclosing_func_name(
            node, src_bytes, tree_index.enclosing_func_by_id
        ) == _enclosing_func_name(node, src_bytes)
        if node.type == "identifier":
            assert classify_ast_node(
                node,
                "python",
                src_bytes,
                imported_pkgs,
                parent_by_id=tree_index.parent_by_id,
                anc_flags_by_id=tree_index.anc_flags_by_id,
            ) == classify_ast_node(node, "python", src_bytes, imported_pkgs)
        stack.extend(node.named_children)

    facts_fast = extract_facts(
        "python",
        "m.py",
        src_bytes,
        root,
        "m",
        parent_by_id=tree_index.parent_by_id,
        nearest_scope_by_id=tree_index.nearest_scope_by_id,
    )
    facts_base = extract_facts("python", "m.py", src_bytes, root, "m")
    assert facts_fast == facts_base

    expected_facts = {
        ("import", "os", None),
        ("import", "pkg", None),
        ("decorator", "dec_mod", None),
        ("call", "dec_mod", None),
        ("call", "y.run", "m.outer"),
        ("inherits", "Helper", "m.outer.InnerCls"),
        ("decorator", "dec_method", "m.outer.InnerCls"),
        ("call", "self.call", "m.outer.InnerCls.amethod"),
        ("decorator", "dec_nested", "m.outer.InnerCls"),
        ("call", "x.deep", "m.outer.InnerCls.nested.deepest"),
        ("call", "deepest", "m.outer.InnerCls.nested"),
        ("call", "a", "m.outer"),
        ("register", "a", "m.outer"),
        ("decorator", "dec_async", None),
        ("call", "os.getcwd", "m.top_async"),
        ("call", "top_call", None),
    }
    actual_facts = {(f["kind"], f["name_text"], f["enclosing_fqname"]) for f in facts_fast}
    assert actual_facts == expected_facts

    # Independent oracle for enclosing function names and AST roles on representative positions.
    roles_by_pos = classify_ast_roles(
        src_bytes,
        "python",
        [
            (2, 7),  # os in `import os`
            (5, 1),  # dec_mod
            (6, 13),  # Helper in `x: Helper`
            (9, 19),  # Helper in `class InnerCls(Helper)`
            (12, 24),  # call in `self.call()`
            (17, 25),  # deep in `x.deep()`
            (24, 11),  # os in `os.getcwd()`
            (26, 0),  # top_lambda
            (26, 25),  # attr in `z.attr`
            (27, 0),  # top_call
        ],
    )
    assert roles_by_pos == {
        (2, 7): RefRole.IMPORT,
        (5, 1): RefRole.DECORATOR,
        (6, 13): RefRole.TYPE_REF,
        (9, 19): RefRole.TYPE_REF,
        (12, 24): RefRole.METHOD_CALL,
        (17, 25): RefRole.METHOD_CALL,
        (24, 11): RefRole.UNKNOWN,
        (26, 0): RefRole.WRITE,
        (26, 25): RefRole.FIELD_READ,
        (27, 0): RefRole.METHOD_CALL,
    }
    assert classify_python_call_qualifiers(src_bytes, [(24, 11)]) == {
        (24, 11): ("getcwd", RefRole.METHOD_CALL),
    }

    enclosing_by_text: dict[str, str | None] = {}
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "call":
            txt = src_bytes[n.start_byte : n.end_byte].decode("utf-8")
            enclosing_by_text[txt] = _enclosing_func_name(
                n, src_bytes, tree_index.enclosing_func_by_id
            )
        stack.extend(n.named_children)
    assert enclosing_by_text["self.call()"] == "amethod"
    assert enclosing_by_text["x.deep()"] == "deepest"
    assert enclosing_by_text["deepest()"] == "nested"
    assert enclosing_by_text["os.getcwd()"] == "top_async"
    assert enclosing_by_text["top_call()"] is None


def test_many_calls_linear_step_growth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from arch_indexer.facts import extract as facts_extract
    from arch_indexer.plugins import python_plugin
    from arch_indexer.plugins.python_plugin import PythonPlugin

    anc_calls = 0
    orig_ancestors = ast_roles._ancestors

    def counting_ancestors(node):
        nonlocal anc_calls
        anc_calls += 1
        return orig_ancestors(node)

    monkeypatch.setattr(ast_roles, "_ancestors", counting_ancestors)

    scope_steps = 0
    orig_scope_kind = facts_extract._Extractor._scope_kind

    def counting_scope_kind(self, node):
        nonlocal scope_steps
        scope_steps += 1
        return orig_scope_kind(self, node)

    monkeypatch.setattr(facts_extract._Extractor, "_scope_kind", counting_scope_kind)

    visited_nodes = 0
    orig_build = python_plugin._build_tree_index

    def counting_build(root, source_bytes):
        nonlocal visited_nodes
        idx = orig_build(root, source_bytes)
        visited_nodes += len(idx.enclosing_func_by_id)
        return idx

    monkeypatch.setattr(python_plugin, "_build_tree_index", counting_build)

    counts: dict[int, tuple[int, int]] = {}
    for n in (200, 800):
        anc_calls = 0
        scope_steps = 0
        visited_nodes = 0
        repo = tmp_path / f"repo_{n}"
        repo.mkdir()
        expr = " + ".join(["a.g()"] * n)
        (repo / "big.py").write_text(f"def foo(a):\n    return {expr}\n", encoding="utf-8")
        plugin = PythonPlugin()
        unit = plugin.detect(repo)[0]
        res = plugin.index_unit_tier2(unit)
        assert res.success is True
        assert len(res.references) == n
        assert anc_calls == 0
        counts[n] = (visited_nodes, scope_steps)

    v200, s200 = counts[200]
    v800, s800 = counts[800]
    assert v800 < v200 * 6
    assert s800 < s200 * 6


def test_deep_nesting_many_calls_no_recursion_error(tmp_path: Path) -> None:
    from arch_indexer.plugins.python_plugin import PythonPlugin

    repo = tmp_path / "deep_calls"
    repo.mkdir()
    n = 2500
    expr = " + ".join(["a.g()"] * n)
    (repo / "big.py").write_text(f"def foo(a):\n    return {expr}\n", encoding="utf-8")
    plugin = PythonPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    assert res.success is True
    assert len(res.references) == n


def test_only_one_tree_index_alive_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gc
    import weakref

    from arch_indexer.plugins import python_plugin
    from arch_indexer.plugins.python_plugin import PythonPlugin

    (tmp_path / "a.py").write_text("def f():\n    return g()\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("def h():\n    return k()\n", encoding="utf-8")
    (tmp_path / "c.py").write_text(
        "from fastapi import APIRouter, FastAPI\n"
        "app = FastAPI()\n"
        "r = APIRouter()\n"
        "def mount():\n"
        "    app.include_router(r)\n",
        encoding="utf-8",
    )

    refs: list[weakref.ReferenceType] = []
    alive_when_next_built: list[int] = []
    orig_build = python_plugin._build_tree_index

    def tracking_build(root, source_bytes):
        gc.collect()
        alive_when_next_built.append(sum(1 for r in refs if r() is not None))
        idx = orig_build(root, source_bytes)
        refs.append(weakref.ref(idx))
        return idx

    monkeypatch.setattr(python_plugin, "_build_tree_index", tracking_build)

    plugin = PythonPlugin()
    unit = plugin.detect(tmp_path)[0]
    res = plugin.index_unit_tier2(unit)
    assert res.success is True
    # 1 lazy build in _collect_router_mounts for c.py + 3 per-file builds in _analyze_file.
    assert len(refs) == 4
    assert alive_when_next_built == [0, 0, 0, 0]


def test_extract_facts_uses_passed_maps_and_falls_back_on_missing_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tree_sitter_python as tspython

    from arch_indexer.facts import extract as facts_extract
    from arch_indexer.facts import extract_facts

    src = """
class Outer:
    def method(self):
        return self.helper()
"""
    src_bytes = src.encode("utf-8")
    root = Parser(Language(tspython.language())).parse(src_bytes).root_node
    expected = extract_facts("python", "m.py", src_bytes, root, "m")

    def forbid_build(self, _root):
        raise AssertionError("_build_tree_maps should not run when maps are passed")

    monkeypatch.setattr(facts_extract._Extractor, "_build_tree_maps", forbid_build)
    actual = extract_facts(
        "python",
        "m.py",
        src_bytes,
        root,
        "m",
        parent_by_id={},
        nearest_scope_by_id={},
    )
    assert [(f["kind"], f["name_text"], f["enclosing_fqname"]) for f in actual] == [
        ("call", "self.helper", "m.Outer.method")
    ]
    assert actual == expected
