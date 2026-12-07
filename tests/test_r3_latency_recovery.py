"""Regression tests for Round-3 PR 1: Gate 3 latency recovery and query reach speedup."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import arch_indexer.core.source_scope as source_scope
from arch_indexer.callgraph import build_call_graph
from arch_indexer.core.rule_engine import ScopeOptions
from arch_indexer.core.source_scope import is_excluded_by_scope
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers
from arch_indexer.query import resolve_symbol
from arch_indexer.reach import _LazyFactReverseIndex, query_reach


def test_is_excluded_by_scope_default_fast_path_cached() -> None:
    """Default-scope path exclusion must be cached and avoid PurePosixPath overhead."""
    assert hasattr(source_scope, "_is_default_excluded")
    cache_fn = source_scope._is_default_excluded
    cache_fn.cache_clear()

    cases = [
        ("e2e/spec.ts", True),
        ("frontend/e2e-demo/app.tsx", True),
        ("tests/e2e_suite/login.py", True),
        ("./e2e/foo.py", True),
        ("src\\e2e\\bar.ts", True),
        ("e2e", False),
        ("src/main.py", False),
        ("foo.py", False),
        ("", False),
        ("/", False),
    ]
    for path, expected in cases:
        assert is_excluded_by_scope(path) is expected
        assert is_excluded_by_scope(path) is expected

    info = cache_fn.cache_info()
    assert info.hits >= len(cases)

    opts = ScopeOptions(exclude_scripts=True)
    assert is_excluded_by_scope("scripts/deploy.sh", opts) is True
    assert is_excluded_by_scope("src/app.py", opts) is False


def test_symbols_name_index_exists(tmp_path: Path) -> None:
    """IndexStore must create idx_symbols_name on symbols(name)."""
    store = IndexStore(tmp_path / "index.db")
    try:
        row = store.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_symbols_name'"
        ).fetchone()
        assert row is not None
    finally:
        store.close()


def test_resolve_symbol_dotted_suffix_uses_name_index(tmp_path: Path) -> None:
    """Dotted suffix resolution should resolve accurately and leverage idx_symbols_name."""
    store = IndexStore(tmp_path / "index.db")
    try:
        store.conn.execute(
            "INSERT INTO files (path, language, module, sha256, line_count, tier) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("src/svc.py", "python", "src", "abc", 20, 2),
        )
        store.conn.execute(
            "INSERT INTO symbols "
            "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "pkg.svc.MyService.processDocument",
                "processDocument",
                "method",
                "src/svc.py",
                5,
                15,
                "def",
            ),
        )
        store.conn.commit()
        res = resolve_symbol(store.conn, "MyService.processDocument")
        assert res.fqnames == ["pkg.svc.MyService.processDocument"]
        assert res.match_kind == "suffix"
    finally:
        store.close()


def test_persisted_register_edges_in_call_edges_and_reach(tmp_path: Path) -> None:
    """run_index persists register edges into call_edges and reach skips facts scan."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def on_event():\n"
        "    return 42\n"
        "\n"
        "def register_handler(cb):\n"
        "    pass\n"
        "\n"
        "def main():\n"
        "    register_handler(on_event)\n"
        "\n"
        'if __name__ == "__main__":\n'
        "    main()\n"
    )
    cache_dir = tmp_path / "cache"
    docs_dir = tmp_path / "docs"
    rc = run_index(repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(docs_dir))
    assert rc in (0, 2)

    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        assert store.get_meta("call_edges_has_registers") == "1"
        reg_edges = store.conn.execute(
            "SELECT caller_fqname, callee_fqname, edge_kind FROM call_edges "
            "WHERE edge_kind = 'registers'"
        ).fetchall()
        assert any(
            r["caller_fqname"].endswith("main") and r["callee_fqname"].endswith("on_event")
            for r in reg_edges
        )

        # _LazyFactReverseIndex should short-circuit _register_edges_for when persisted.
        tables = {
            r[0] for r in store.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        fact_idx = _LazyFactReverseIndex(store.conn, include_tests=False, tables=tables)
        assert fact_idx._register_edges_for(["app.on_event"]) == {}

        # query_reach still finds main -> on_event via persisted call_edges.
        reach = query_reach(store.conn, "on_event")
        assert len(reach["chains"]) >= 1
        assert any(edge["kind"] == "registers" for c in reach["chains"] for edge in c["edges"])

        # build_call_graph must not duplicate registers edges.
        cg = build_call_graph(store.conn)
        main_edges = [
            e
            for e in cg.forward.get("app.main", [])
            if e.callee == "app.on_event" and e.kind == "registers"
        ]
        assert len(main_edges) == 1
    finally:
        store.close()


def test_mcp_handle_refs_does_not_double_resolve_symbol(tmp_path: Path) -> None:
    """MCP _handle_refs with via_dispatch=True must reuse resolution without re-resolving."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "svc.py").write_text(
        "class Base:\n"
        "    def run(self):\n"
        "        pass\n"
        "\n"
        "class Impl(Base):\n"
        "    def run(self):\n"
        "        return 1\n"
        "\n"
        "def caller(b: Base):\n"
        "    b.run()\n"
    )
    cache_dir = tmp_path / "cache"
    docs_dir = tmp_path / "docs"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(docs_dir))

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, docs_dir=str(docs_dir))
    try:
        with (
            patch("arch_indexer.mcp.handlers.resolve_symbol", wraps=resolve_symbol) as spy_h,
            patch("arch_indexer.query.resolve_symbol", wraps=resolve_symbol) as spy_q,
        ):
            res = handlers.dispatch("refs", {"symbol": "Impl.run", "via_dispatch": True})
        assert res["found"] is True
        assert spy_h.call_count == 0
        assert spy_q.call_count == 1
    finally:
        handlers.close()


def test_registers_edges_not_expanded_as_dispatch(tmp_path: Path) -> None:
    """Persisted registers edges must not trigger polymorphic dispatch or dispatch_dropped."""
    store = IndexStore(tmp_path / "index.db")
    try:
        store.conn.execute(
            "INSERT INTO files (path, language, module, sha256, line_count, tier) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("src/app.py", "python", "src", "abc", 40, 2),
        )
        symbols = [
            ("app.setup", "setup", "function", 1, 5),
            ("app.Base", "Base", "class", 7, 12),
            ("app.Base.handle", "handle", "method", 8, 10),
            ("app.Impl", "Impl", "class", 14, 19),
            ("app.Impl.handle", "handle", "method", 15, 17),
        ]
        for fq, name, kind, sl, el in symbols:
            store.conn.execute(
                "INSERT INTO symbols "
                "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (fq, name, kind, "src/app.py", sl, el, fq),
            )
        store.conn.execute(
            "INSERT INTO symbol_relations "
            "(source_fqname, target_fqname, kind, file_path, line, tier) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("app.Impl", "app.Base", "extends", "src/app.py", 14, "scip"),
        )
        store.conn.execute(
            "INSERT INTO symbol_relations "
            "(source_fqname, target_fqname, kind, file_path, line, tier) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("app.Impl.handle", "app.Base.handle", "overrides", "src/app.py", 15, "scip"),
        )
        store.conn.execute(
            "INSERT INTO entrypoints "
            "(kind, name, method, route_or_trigger, symbol_fqname, file_path, line) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("cli", "setup", None, "setup", "app.setup", "src/app.py", 1),
        )
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            ("app.setup", "app.Base.handle", "src/app.py", 3, "registers"),
        )
        store.conn.commit()

        cg = build_call_graph(store.conn)
        assert not any(
            e.callee == "app.Impl.handle" and e.kind == "dispatch"
            for e in cg.forward.get("app.setup", [])
        )
        assert "app.Base.handle" not in cg.dispatch_dropped

        reach = query_reach(store.conn, "app.Impl.handle")
        # The supertype seed (Base.handle) is still reached via the registers edge, but the
        # registers edge itself must never be relabeled or expanded as dispatch.
        assert len(reach["chains"]) == 1
        (edge,) = reach["chains"][0]["edges"]
        assert edge["caller"] == "app.setup"
        assert edge["callee"] == "app.Base.handle"
        assert edge["kind"] == "registers"
        assert not any(e["kind"] == "dispatch" for c in reach["chains"] for e in c["edges"])
        assert reach["dispatch_dropped"] == []

        cg_capped = build_call_graph(store.conn, fanout_cap=0)
        assert "app.Base.handle" not in cg_capped.dispatch_dropped

        reach_capped = query_reach(store.conn, "app.Impl.handle", fanout_cap=0)
        assert reach_capped["dispatch_dropped"] == []
    finally:
        store.close()


def test_registers_edges_do_not_mark_be_handlers_wired(tmp_path: Path) -> None:
    """Persisted registers edges must not mark route handlers as wired in ai_audit/dead_routes."""
    from arch_indexer.checks.ai_audit import _fetch_wired_be_symbols as check_wired
    from arch_indexer.mcp.audit_handlers import _fetch_wired_be_symbols as mcp_wired

    store = IndexStore(tmp_path / "index.db")
    try:
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            ("app.register_routes", "app.orphan_handler", "src/routes.py", 10, "registers"),
        )
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            ("app.worker", "app.called_handler", "src/worker.py", 20, "call"),
        )
        store.conn.commit()

        fqs = ["app.orphan_handler", "app.called_handler"]
        assert check_wired(store.conn, fqs) == {"app.called_handler"}
        assert mcp_wired(store.conn, fqs) == {"app.called_handler"}
    finally:
        store.close()
