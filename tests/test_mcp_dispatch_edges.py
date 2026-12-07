# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for persisted polymorphic dispatch edges and MCP refs/reach/blast_radius."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.callgraph import build_call_graph
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.mcp import ReadOnlyMcpHandlers
from arch_indexer.reach import query_reach


def _seed_dispatch_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    pkg = repo / "app"
    pkg.mkdir(parents=True)
    (repo / ".arch-indexer.toml").write_text("[graph]\ndispatch_fanout_cap = 2\n", encoding="utf-8")
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "handlers.py").write_text(
        "class Handler:\n"
        "    def execute(self) -> str:\n"
        "        return 'base'\n\n"
        "class AlphaHandler(Handler):\n"
        "    def execute(self) -> str:\n"
        "        return 'alpha'\n\n"
        "class BetaHandler(Handler):\n"
        "    def execute(self) -> str:\n"
        "        return 'beta'\n\n"
        "class LocalBase:\n"
        "    def run(self) -> str:\n"
        "        return 'local'\n\n"
        "class LocalOne(LocalBase):\n"
        "    def run(self) -> str:\n"
        "        return '1'\n\n"
        "class LocalTwo(LocalBase):\n"
        "    def run(self) -> str:\n"
        "        return '2'\n\n"
        "class LocalThree(LocalBase):\n"
        "    def run(self) -> str:\n"
        "        return '3'\n",
        encoding="utf-8",
    )
    (pkg / "router.py").write_text(
        "from app.handlers import Handler, LocalBase\n\n"
        "class Router:\n"
        "    def route_handler(self, h: Handler) -> str:\n"
        "        return Handler.execute(h)\n\n"
        "    def route_local(self, b: LocalBase) -> str:\n"
        "        return LocalBase.run(b)\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)
    return repo, cache_dir


def test_populate_persists_bounded_dispatch_edges_in_call_edges(tmp_path: Path) -> None:
    repo, cache_dir = _seed_dispatch_repo(tmp_path)
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        edges = store.get_call_edge_records()
        dispatch_edges = [e for e in edges if e["edge_kind"] == "dispatch"]
        call_edges = [e for e in edges if e["edge_kind"] == "call"]

        assert any(
            e["caller_fqname"].endswith("Router.route_handler")
            and e["callee_fqname"].endswith("AlphaHandler.execute")
            for e in dispatch_edges
        ), f"Expected persisted dispatch edge to AlphaHandler.execute, got {dispatch_edges}"
        assert any(
            e["caller_fqname"].endswith("Router.route_handler")
            and e["callee_fqname"].endswith("BetaHandler.execute")
            for e in dispatch_edges
        )
        assert any(
            e["caller_fqname"].endswith("Router.route_handler")
            and e["callee_fqname"].endswith("Handler.execute")
            for e in call_edges
        )
        assert not any(
            "LocalOne" in e["callee_fqname"]
            or "LocalTwo" in e["callee_fqname"]
            or "LocalThree" in e["callee_fqname"]
            for e in dispatch_edges
        ), "Over-cap local polymorphism must not be persisted as dispatch edges"

        fast_cg = build_call_graph(store.conn)
        fallback_conn = sqlite3.connect(":memory:")
        fallback_conn.row_factory = sqlite3.Row
        store.conn.backup(fallback_conn)
        fallback_conn.execute("DELETE FROM call_edges")
        fallback_cg = build_call_graph(fallback_conn)
        fallback_conn.close()
        assert fast_cg.forward == fallback_cg.forward
        assert fast_cg.reverse == fallback_cg.reverse


def test_mcp_refs_via_dispatch_default_on_and_reports_edge_kind(tmp_path: Path) -> None:
    repo, cache_dir = _seed_dispatch_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        refs_default = handlers.dispatch("refs", {"symbol": "AlphaHandler.execute"})
        assert refs_default["found"] is True
        assert refs_default["total"] >= 1
        assert any(
            r["file_path"] == "app/router.py" and r["edge_kind"] == "dispatch"
            for r in refs_default["references"]
        )

        refs_no_dispatch = handlers.dispatch(
            "refs", {"symbol": "AlphaHandler.execute", "via_dispatch": False}
        )
        assert refs_no_dispatch["found"] is True
        assert refs_no_dispatch["total"] == 0

        direct_refs = handlers.dispatch("refs", {"symbol": "Handler.execute"})
        assert direct_refs["found"] is True
        assert any(
            r["file_path"] == "app/router.py" and r["edge_kind"] == "call"
            for r in direct_refs["references"]
        )
    finally:
        handlers.close()


def test_mcp_reach_and_blast_radius_traverse_dispatch_edges(tmp_path: Path) -> None:
    repo, cache_dir = _seed_dispatch_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        reach = handlers.dispatch(
            "reach",
            {"target": "AlphaHandler.execute", "direction": "backward", "max_depth": 3},
        )
        assert reach["found"] is True
        assert any(n["fqname"].endswith("Router.route_handler") for n in reach["nodes"])
        assert any(
            e["edge_kind"] == "dispatch" and e["callee"].endswith("AlphaHandler.execute")
            for e in reach["edges"]
        )

        blast = handlers.dispatch("blast_radius", {"file_or_symbol": "AlphaHandler.execute"})
        assert blast["found"] is True
        assert len(blast["impacted_symbols"]) > 1
        assert any(s["fqname"].endswith("Router.route_handler") for s in blast["impacted_symbols"])
    finally:
        handlers.close()


def test_query_reach_sql_fastpath_respects_query_time_fanout_cap(tmp_path: Path) -> None:
    repo, cache_dir = _seed_dispatch_repo(tmp_path)
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db) as store:
        store.conn.execute(
            "INSERT INTO entrypoints "
            "(kind, name, method, route_or_trigger, symbol_fqname, file_path, line) "
            "VALUES ('cli', 'route_handler', NULL, 'route', "
            "'app.router.Router.route_handler', 'app/router.py', 4)"
        )
        store.conn.commit()
        fast_res = query_reach(store.conn, "AlphaHandler.execute", fanout_cap=1)
        fallback_conn = sqlite3.connect(":memory:")
        fallback_conn.row_factory = sqlite3.Row
        store.conn.backup(fallback_conn)
        fallback_conn.execute("DELETE FROM call_edges")
        fallback_res = query_reach(fallback_conn, "AlphaHandler.execute", fanout_cap=1)
        fallback_conn.close()

        # At cap=1 the persisted dispatch edge (2 implementations) must be ignored. The
        # only remaining chain is the direct call to the overridden base method, which
        # reach seeds by design (targets expand to the supertype methods they override).
        assert fast_res["chains"] == fallback_res["chains"]
        chain_edges = [
            (e["caller"], e["callee"], e["kind"]) for c in fast_res["chains"] for e in c["edges"]
        ]
        assert chain_edges == [
            ("app.router.Router.route_handler", "app.handlers.Handler.execute", "call")
        ]
        assert fast_res["dispatch_dropped"] == fallback_res["dispatch_dropped"]
        assert any(
            d["symbol"].endswith("Handler.execute") and d["implementations"] == 2
            for d in fast_res["dispatch_dropped"]
        )


def test_mcp_refs_limit_does_not_double_count_and_uses_caller_key(tmp_path: Path) -> None:
    repo, cache_dir = _seed_dispatch_repo(tmp_path)
    router = repo / "app" / "router.py"
    router.write_text(
        router.read_text(encoding="utf-8")
        + "\n    def route_handler_two(self, h: Handler) -> str:\n"
        + "        return Handler.execute(h)\n",
        encoding="utf-8",
    )
    assert run_index(repo, offline=True, cache_dir=cache_dir) in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db) as store:
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES ('app.extra.Extra.call', 'app.handlers.AlphaHandler.execute', "
            "'app/extra.py', 99, 'dispatch')"
        )
        store.conn.commit()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        limited = handlers.dispatch(
            "refs", {"symbol": "AlphaHandler.execute", "limit": 1, "kind": "ALL"}
        )
        assert limited["found"] is True
        assert limited["returned"] == 1
        assert limited["total"] == 3

        all_refs = handlers.dispatch("refs", {"symbol": "AlphaHandler.execute", "limit": 10})
        assert all_refs["total"] == 3
        extra = [r for r in all_refs["references"] if r["file_path"] == "app/extra.py"]
        assert len(extra) == 1
        assert extra[0]["caller"] == "app.extra.Extra.call"
        assert "caller_fqname" not in extra[0]
    finally:
        handlers.close()
