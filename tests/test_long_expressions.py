# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for very long binary expressions (3,000+ terms)."""

from __future__ import annotations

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
