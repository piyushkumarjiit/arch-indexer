# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Python ``__main__ -> <module>`` boot edges across all edge builders (PR 4b)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.callgraph import build_call_graph
from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.mcp import ReadOnlyMcpHandlers
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore


def _index_repo(repo: Path, cache: Path, docs: Path) -> RepoCachePaths:
    main(["index", "--offline", str(repo), "--cache-dir", str(cache), "--docs-dir", str(docs)])
    return RepoCachePaths.from_repo(repo, cache_dir_override=cache)


def test_python_main_boots_module_across_all_builders(tmp_path: Path) -> None:
    """``__main__ -> <module>`` ``boots`` edge links top-level calls across all builders."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "helpers.py").write_text(
        """\
def setup_logging() -> None:
    pass
""",
        encoding="utf-8",
    )
    (repo / "pipeline.py").write_text(
        """\
from helpers import setup_logging


def run_pipeline() -> None:
    pass


setup_logging()


if __name__ == "__main__":
    run_pipeline()
""",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    paths = _index_repo(repo, cache, docs)

    # 1. Persisted call_edges table contains __main__ -> <module> boots edge.
    with IndexStore(paths.index_db) as store:
        boot_rows = store.conn.execute(
            "SELECT caller_fqname, callee_fqname, file_path, edge_kind "
            "FROM call_edges WHERE edge_kind = 'boots'"
        ).fetchall()
        assert any(
            r["caller_fqname"] == "pipeline.__main__"
            and r["callee_fqname"] == "pipeline.<module>"
            and r["file_path"] == "pipeline.py"
            for r in boot_rows
        )

        # 2. CLI query reach returns __main__ -> <module> -> setup_logging chain.
        reach_res = query_reach(store.conn, "helpers.setup_logging", repo=repo)
        assert len(reach_res["chains"]) == 1
        chain = reach_res["chains"][0]
        assert chain["entrypoint"]["kind"] == "main"
        assert chain["entrypoint"]["symbol_fqname"] == "pipeline.__main__"
        assert [(e["caller"], e["callee"], e["kind"]) for e in chain["edges"]] == [
            ("pipeline.__main__", "pipeline.<module>", "boots"),
            ("pipeline.<module>", "helpers.setup_logging", "call"),
        ]

    # 3. MCP reach & blast_radius find pipeline.__main__.
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache)
    mcp_reach = handlers.dispatch(
        "reach", {"target": "helpers.setup_logging", "direction": "backward"}
    )
    assert any(n["fqname"] == "pipeline.__main__" for n in mcp_reach["nodes"])
    assert any(
        e["caller"] == "pipeline.__main__"
        and e["callee"] == "pipeline.<module>"
        and e["edge_kind"] == "boots"
        for e in mcp_reach["edges"]
    )
    blast = handlers.dispatch("blast_radius", {"file_or_symbol": "helpers.setup_logging"})
    assert any(ep["symbol_fqname"] == "pipeline.__main__" for ep in blast["impacted_entrypoints"])

    # 4. graph.json contains boots edge from ep:main:__main__ to sym:pipeline.<module>.
    graph = json.loads((docs / "graph.json").read_text(encoding="utf-8"))
    mod_node = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "module_symbol" and n["symbol"] == "pipeline.<module>"
    )
    main_node = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint" and n["metadata"].get("kind") == "main"
    )
    assert any(
        e["kind"] == "boots" and e["source"] == main_node["id"] and e["target"] == mod_node["id"]
        for e in graph["edges"]
    )

    # 5. build_call_graph & query_reach fallback (when call_edges is empty).
    with IndexStore(paths.index_db) as store:
        store.conn.execute("DELETE FROM call_edges")
        store.conn.commit()
        cg = build_call_graph(store.conn, repo=repo)
        assert any(
            e.callee == "pipeline.<module>" and e.kind == "boots"
            for e in cg.forward.get("pipeline.__main__", ())
        )
        fallback_reach = query_reach(store.conn, "helpers.setup_logging", repo=repo)
        assert len(fallback_reach["chains"]) == 1
        assert fallback_reach["chains"][0]["entrypoint"]["symbol_fqname"] == "pipeline.__main__"


def test_python_main_boots_duplicate_module_names_with_at_path(tmp_path: Path) -> None:
    """Duplicate module names preserve ``@<path>`` suffix on ``<module>`` boot targets."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "shared_log.py").write_text(
        """\
def setup_logging() -> None:
    pass
""",
        encoding="utf-8",
    )
    (repo / "pkg.py").write_text(
        """\
from shared_log import setup_logging


def run_a() -> None:
    pass


setup_logging()


if __name__ == "__main__":
    run_a()
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "__init__.py").write_text(
        """\
def run_b() -> None:
    pass


if __name__ == "__main__":
    run_b()
""",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    paths = _index_repo(repo, cache, docs)

    with IndexStore(paths.index_db) as store:
        boot_rows = store.conn.execute(
            "SELECT caller_fqname, callee_fqname, file_path, edge_kind "
            "FROM call_edges WHERE edge_kind = 'boots'"
        ).fetchall()
        assert len(boot_rows) == 1
        assert boot_rows[0]["callee_fqname"] == "pkg.<module>@pkg.py"
        assert boot_rows[0]["file_path"] == "pkg.py"

        reach_res = query_reach(store.conn, "shared_log.setup_logging", repo=repo)
        assert any(
            c["entrypoint"]["file_path"] == "pkg.py"
            and c["edges"][0]["callee"] == "pkg.<module>@pkg.py"
            for c in reach_res["chains"]
        )

    graph = json.loads((docs / "graph.json").read_text(encoding="utf-8"))
    mod_a = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "module_symbol" and n["symbol"] == "pkg.<module>@pkg.py"
    )
    main_a = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint"
        and n["metadata"].get("kind") == "main"
        and n["file"] == "pkg.py"
    )
    main_b = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint"
        and n["metadata"].get("kind") == "main"
        and n["file"] == "pkg/__init__.py"
    )
    boots = [e for e in graph["edges"] if e["kind"] == "boots"]
    assert any(e["source"] == main_a["id"] and e["target"] == mod_a["id"] for e in boots)
    assert not any(e["source"] == main_b["id"] for e in boots)


def test_build_call_graph_with_entrypoints_and_without_facts_table(tmp_path: Path) -> None:
    """``build_call_graph`` works when ``entrypoints`` exists without ``facts``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "helpers.py").write_text("def setup_logging() -> None:\n    pass\n", encoding="utf-8")
    (repo / "pipeline.py").write_text(
        "from helpers import setup_logging\n"
        "setup_logging()\n"
        'if __name__ == "__main__":\n'
        "    pass\n",
        encoding="utf-8",
    )

    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    with IndexStore(paths.index_db) as store:
        store.conn.execute("DROP TABLE facts")
        store.conn.execute("DELETE FROM call_edges")
        store.conn.commit()
        cg = build_call_graph(store.conn, repo=repo)
        assert any(
            e.callee == "pipeline.<module>" and e.kind == "boots"
            for e in cg.forward.get("pipeline.__main__", ())
        )
