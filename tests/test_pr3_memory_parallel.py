from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core import scip_pb2
from arch_indexer.core.config import (
    RepoCachePaths,
    effective_jvm_heap_mb,
    effective_node_heap_mb,
)
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit, parallel_map_ordered
from arch_indexer.plugins.scip import ingest_scip


def test_effective_heap_caps_for_low_mem_hosts(monkeypatch) -> None:
    monkeypatch.delenv("ARCH_INDEXER_NODE_HEAP_MB", raising=False)
    monkeypatch.delenv("ARCH_INDEXER_JVM_HEAP_MB", raising=False)

    assert effective_node_heap_mb(total_mem_mb=7168) == 1024
    assert effective_jvm_heap_mb(total_mem_mb=7168) == 1024
    assert effective_node_heap_mb(total_mem_mb=7168, max_parallel_units=2) == 512
    assert effective_jvm_heap_mb(total_mem_mb=16384) == 1536
    assert effective_node_heap_mb(total_mem_mb=31744) == 1536
    assert effective_jvm_heap_mb(total_mem_mb=49152) == 2048

    # Explicit overrides and env vars bypass host caps.
    assert effective_node_heap_mb(4096, total_mem_mb=7168) == 4096
    monkeypatch.setenv("ARCH_INDEXER_JVM_HEAP_MB", "3072")
    assert effective_jvm_heap_mb(total_mem_mb=7168) == 3072


def test_parallel_map_ordered_preserves_order() -> None:
    items = [5, 1, 4, 2, 3]
    assert parallel_map_ordered(items, lambda x: x * 10, max_workers=3) == [50, 10, 40, 20, 30]


def test_scip_external_symbol_kind_for_relationships(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "impl.ts").write_text("export class Impl implements Base {}\n")

    ext_iface = "scip-typescript npm ext 1.0.0 Base#"
    impl_sym = "scip-typescript npm app 1.0.0 src/`impl.ts`/Impl#"
    scip_index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="src/impl.ts",
                language="TypeScript",
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=impl_sym,
                        kind=scip_pb2.SymbolInformation.Class,
                        relationships=[
                            scip_pb2.Relationship(symbol=ext_iface, is_implementation=True)
                        ],
                    )
                ],
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=impl_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 13, 0, 17],
                    )
                ],
            )
        ],
        external_symbols=[
            scip_pb2.SymbolInformation(
                symbol=ext_iface,
                kind=scip_pb2.SymbolInformation.Interface,
            )
        ],
    )
    scip_file = tmp_path / "ext.scip"
    scip_file.write_bytes(scip_index.SerializeToString())
    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=repo,
        files=[repo / "src" / "impl.ts"],
    )
    res = ingest_scip(scip_file, unit)
    assert any(
        r["source_fqname"].endswith("Impl") and r["kind"] == "implements"
        for r in res.symbol_relations
    )


def test_index_logs_peak_rss_and_stays_deterministic(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg_a").mkdir(parents=True)
    (repo / "pkg_b").mkdir(parents=True)
    (repo / "pkg_a" / "__init__.py").write_text("")
    (repo / "pkg_b" / "__init__.py").write_text("")
    (repo / "pkg_a" / "a.py").write_text(
        "from pkg_b.b import helper\ndef main():\n    return helper()\n"
    )
    (repo / "pkg_b" / "b.py").write_text("def helper():\n    return 42\n")

    docs1 = repo / "docs1"
    cache1 = tmp_path / "cache1"
    run_index(
        repo, offline=True, force_full=True, docs_dir=str(docs1), cache_dir=cache1, viewer="none"
    )
    out1 = capsys.readouterr().out
    assert "Peak RSS:" in out1

    paths1 = RepoCachePaths.from_repo(repo, cache_dir_override=cache1)
    master1 = json.loads(paths1.master_index_json.read_text(encoding="utf-8"))
    assert master1["peak_rss_mb"] > 0

    docs2 = repo / "docs2"
    cache2 = tmp_path / "cache2"
    run_index(
        repo,
        offline=True,
        force_full=True,
        max_parallel_units=2,
        docs_dir=str(docs2),
        cache_dir=cache2,
        viewer="none",
    )
    capsys.readouterr()
    assert (docs1 / "graph.json").read_text(encoding="utf-8") == (docs2 / "graph.json").read_text(
        encoding="utf-8"
    )
