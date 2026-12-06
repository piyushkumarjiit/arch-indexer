# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.bundle import build_bundle, build_flows
from arch_indexer.describe import _rank_top_flows
from arch_indexer.indexer import EXIT_DELTA_DETECTED, run_index
from arch_indexer.store import IndexStore

_EXPECTED_PHASES = (
    "discover",
    "plan",
    "tier1_scip",
    "persist_and_rules",
    "call_edges",
    "graph",
    "bundle",
)


def _part() -> list[dict]:
    return [
        {
            "id": "part:app",
            "name": "app",
            "kind": "service",
            "root": "app",
            "group_ids": ["mod:app"],
            "counts": {"files": 1, "loc": 50, "entrypoints": 1, "symbols": 1},
            "evidence": [{"file": "app/main.py", "line": 1, "source": "scip"}],
        }
    ]


def test_build_flows_diversifies_per_entry_boundaries() -> None:
    ds_nodes = [
        {"id": f"ds:store_{i:02d}", "kind": "datastore", "label": f"DS{i}", "evidence": []}
        for i in range(10)
    ]
    ext_nodes = [
        {"id": f"ext:api_{i:02d}", "kind": "external", "label": f"Ext{i}", "evidence": []}
        for i in range(2)
    ]
    edges = [
        {
            "source": "ep:GET:/all",
            "target": n["id"],
            "kind": "calls",
            "file": "app/main.py",
            "line": 10 + idx,
            "tier": "scip",
            "confidence": "exact",
        }
        for idx, n in enumerate([*ds_nodes, *ext_nodes])
    ]
    graph = {
        "modules": [{"id": "mod:app", "name": "app", "label": "app", "files": 1, "loc": 50}],
        "nodes": [
            {
                "id": "ep:GET:/all",
                "kind": "entrypoint",
                "label": "GET /all",
                "module_id": "mod:app",
                "file": "app/main.py",
                "line": 1,
            },
            *ds_nodes,
            *ext_nodes,
        ],
        "edges": edges,
        "data_stores": ds_nodes,
        "external_sinks": ext_nodes,
        "resources": [],
        "sidecars": [],
    }

    flows = build_flows(graph, parts=_part())
    assert len(flows) == 3
    ends = [f["ends_at"] for f in flows]
    assert any(e.startswith("ext:") for e in ends), f"expected ext:* in top-3, got {ends}"
    assert any(e.startswith("ds:") for e in ends), f"expected ds:* in top-3, got {ends}"


def test_overview_flow_index_and_rank_top_flows_diversify_across_entries() -> None:
    ds_nodes = [
        {
            "id": f"ds:db_{i:02d}",
            "kind": "datastore",
            "label": f"DB{i}",
            "evidence": [f"app/main.py:{i + 1}"],
        }
        for i in range(10)
    ]
    ext_nodes = [
        {
            "id": f"ext:http_{i:02d}",
            "kind": "external",
            "label": f"HTTP{i}",
            "evidence": [f"app/main.py:{30 + i}"],
        }
        for i in range(2)
    ]
    svc_nodes = [
        {
            "id": "svc:ocr",
            "name": "ocr",
            "kind": "sidecar",
            "label": "OCR",
            "source": "docker-compose.yml:10",
            "evidence": ["app/main.py:40"],
        },
    ]
    entry_nodes = []
    edges = []
    for i in range(10):
        ep_id = f"ep:GET:/ds_{i:02d}"
        entry_nodes.append(
            {
                "id": ep_id,
                "kind": "entrypoint",
                "label": f"GET /ds_{i:02d}",
                "module_id": "mod:app",
                "file": "app/main.py",
                "line": i + 1,
            }
        )
        edges.append(
            {
                "source": ep_id,
                "target": f"ds:db_{i:02d}",
                "kind": "reads",
                "file": "app/main.py",
                "line": i + 1,
                "tier": "scip",
                "confidence": "exact",
            }
        )
    for i in range(2):
        ep_id = f"ep:POST:/ext_{i:02d}"
        entry_nodes.append(
            {
                "id": ep_id,
                "kind": "entrypoint",
                "label": f"POST /ext_{i:02d}",
                "module_id": "mod:app",
                "file": "app/main.py",
                "line": 30 + i,
            }
        )
        edges.append(
            {
                "source": ep_id,
                "target": f"ext:http_{i:02d}",
                "kind": "calls",
                "file": "app/main.py",
                "line": 30 + i,
                "tier": "scip",
                "confidence": "exact",
            }
        )
    entry_nodes.append(
        {
            "id": "ep:POST:/svc",
            "kind": "entrypoint",
            "label": "POST /svc",
            "module_id": "mod:app",
            "file": "app/main.py",
            "line": 40,
        }
    )
    edges.append(
        {
            "source": "ep:POST:/svc",
            "target": "svc:ocr",
            "kind": "calls",
            "file": "app/main.py",
            "line": 40,
            "tier": "scip",
            "confidence": "exact",
        }
    )

    graph = {
        "modules": [{"id": "mod:app", "name": "app", "label": "app", "files": 1, "loc": 50}],
        "nodes": entry_nodes,
        "edges": edges,
        "data_stores": ds_nodes,
        "external_sinks": ext_nodes,
        "resources": [],
        "sidecars": svc_nodes,
    }

    overview, _chunks, _search = build_bundle(graph, _part())
    top3_index = [fl["ends_at"] for fl in overview["flow_index"][:3]]
    assert any(e.startswith("ds:") for e in top3_index)
    assert any(e.startswith("ext:") for e in top3_index)
    assert any(e.startswith("svc:") for e in top3_index)

    ranked_top3 = [fl["ends_at"] for fl in _rank_top_flows(overview, 3)]
    assert any(e.startswith("ds:") for e in ranked_top3)
    assert any(e.startswith("ext:") for e in ranked_top3)
    assert any(e.startswith("svc:") for e in ranked_top3)


def test_run_index_records_per_phase_timings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "main.py").write_text(
        "def handler():\n    return {'ok': True}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"

    rc = run_index(repo, offline=True, force_full=True, cache_dir=cache)
    assert rc == EXIT_DELTA_DETECTED

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(cache_paths.index_db) as store:
        raw_timings = store.get_meta("phase_timings_json")
    assert raw_timings is not None
    meta_timings = json.loads(raw_timings)
    assert set(meta_timings.keys()) == set(_EXPECTED_PHASES)
    for phase in _EXPECTED_PHASES:
        assert isinstance(meta_timings[phase], (int, float))
        assert meta_timings[phase] >= 0.0

    master_index = json.loads(cache_paths.master_index_json.read_text(encoding="utf-8"))
    assert "phase_timings" in master_index
    assert master_index["phase_timings"] == meta_timings
