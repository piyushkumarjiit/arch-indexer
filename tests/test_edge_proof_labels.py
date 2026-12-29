# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for edge/def proof labels, graph exactness, bundle honesty, and repo:<id> rules."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.blast_radius import compute_single_target_blast_radius
from arch_indexer.cli import main as cli_main
from arch_indexer.core.bundle import build_bundle
from arch_indexer.core.proof import edge_proof
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers
from arch_indexer.store import IndexStore


def _make_mixed_scip_store(db_path: Path) -> None:
    """Create an index with one SCIP file, one tier-2 file, and mixed call/read/dispatch refs."""
    files = [
        {
            "path": "src/a.ts",
            "language": "typescript",
            "sha256": "1",
            "line_count": 30,
            "module": "mod:a",
            "tier": "scip",
            "ecosystem": "npm",
        },
        {
            "path": "src/b.ts",
            "language": "typescript",
            "sha256": "2",
            "line_count": 20,
            "module": "mod:b",
            "tier": "tree-sitter",
            "ecosystem": "npm",
        },
    ]
    symbols = [
        {
            "fqname": "src.a.entry",
            "name": "entry",
            "kind": "function",
            "file_path": "src/a.ts",
            "start_line": 1,
            "end_line": 15,
            "body_sha256": "s1",
        },
        {
            "fqname": "src.a.knownHelper",
            "name": "knownHelper",
            "kind": "function",
            "file_path": "src/a.ts",
            "start_line": 17,
            "end_line": 25,
            "body_sha256": "s2",
        },
        {
            "fqname": "src.a.fastVar",
            "name": "fastVar",
            "kind": "variable",
            "file_path": "src/a.ts",
            "start_line": 27,
            "end_line": 27,
            "body_sha256": "s3",
        },
        {
            "fqname": "src.b.tier2Helper",
            "name": "tier2Helper",
            "kind": "function",
            "file_path": "src/b.ts",
            "start_line": 1,
            "end_line": 10,
            "body_sha256": "s4",
        },
    ]
    references = [
        # SCIP file calling known symbol -> compiler:scip
        {
            "symbol_fqname": "src.a.knownHelper",
            "file_path": "src/a.ts",
            "line": 3,
            "col": 2,
            "ref_kind": "call",
        },
        # Tier-2 file calling known symbol -> rule:typescript.call (exception when mixed)
        {
            "symbol_fqname": "src.a.knownHelper",
            "file_path": "src/b.ts",
            "line": 4,
            "col": 2,
            "ref_kind": "call",
        },
        # SCIP file calling unknown external symbol -> rule:typescript.call
        {
            "symbol_fqname": "external.pkg.fetch",
            "file_path": "src/a.ts",
            "line": 5,
            "col": 2,
            "ref_kind": "call",
        },
        # SCIP file read reference -> rule:typescript.read
        {
            "symbol_fqname": "src.a.knownHelper",
            "file_path": "src/a.ts",
            "line": 6,
            "col": 2,
            "ref_kind": "read",
        },
    ]
    entrypoints = [
        {
            "id": "ep:http:GET:/a",
            "kind": "http",
            "name": "GET /a",
            "method": "GET",
            "path_or_topic": "/a",
            "route_or_trigger": "/a",
            "symbol_fqname": "src.a.entry",
            "file_path": "src/a.ts",
            "line": 1,
            "confidence": "exact",
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(files=files, symbols=symbols, references=references)
        store.insert_entrypoints(entrypoints)
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "src.a.entry",
                    "callee_fqname": "src.a.knownHelper",
                    "file_path": "src/a.ts",
                    "line": 3,
                    "edge_kind": "call",
                }
            ]
        )


def test_fast_index_never_says_compiler() -> None:
    assert edge_proof("call", "tree-sitter", True, "python") == "rule:python.call"
    assert edge_proof("calls", "heuristic", True, "typescript") == "rule:typescript.calls"


def test_compiler_only_for_known_callee() -> None:
    assert edge_proof("call", "scip", True, "typescript") == "compiler:scip"
    assert edge_proof("call", "scip", False, "typescript") == "rule:typescript.call"


def test_registers_edge_in_scip_file_is_a_rule(tmp_path: Path) -> None:
    assert edge_proof("registers", "scip", True, "typescript") == "rule:typescript.registers"

    files = [
        {
            "path": "src/app.ts",
            "language": "typescript",
            "sha256": "1",
            "line_count": 20,
            "module": "mod:app",
            "tier": "scip",
            "ecosystem": "npm",
        }
    ]
    symbols = [
        {
            "fqname": "src.app.main",
            "name": "main",
            "kind": "function",
            "file_path": "src/app.ts",
            "start_line": 1,
            "end_line": 10,
            "body_sha256": "s1",
        },
        {
            "fqname": "src.app.cb",
            "name": "cb",
            "kind": "function",
            "file_path": "src/app.ts",
            "start_line": 12,
            "end_line": 18,
            "body_sha256": "s2",
        },
    ]
    facts = [
        {
            "file_path": "src/app.ts",
            "line": 3,
            "col": 2,
            "kind": "register",
            "name_text": "on",
            "args_json": json.dumps([{"kind": "ref", "ref_fqname": "src.app.cb"}]),
        }
    ]
    refs = [
        {
            "symbol_fqname": "src.app.cb",
            "file_path": "src/app.ts",
            "line": 4,
            "col": 2,
            "ref_kind": "call",
        },
        {
            "symbol_fqname": "redis.createClient",
            "file_path": "src/app.ts",
            "line": 5,
            "col": 2,
            "ref_kind": "call",
        },
    ]
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(files=files, symbols=symbols, references=refs, facts=facts)
        graph = build_graph(store, tmp_path)

    reg_edges = [e for e in graph["edges"] if e["kind"] == "registers"]
    assert reg_edges
    assert all(e["confidence"] != "exact" for e in reg_edges)

    call_edges = [e for e in graph["edges"] if e["kind"] == "calls"]
    assert call_edges
    assert all(e["confidence"] == "exact" for e in call_edges)

    store_edges = [e for e in graph["edges"] if e["kind"] in ("reads", "writes", "http_request")]
    assert all(e["confidence"] != "exact" for e in store_edges)


def test_exception_rows_carry_their_own_label(tmp_path: Path, capsys, monkeypatch) -> None:
    from arch_indexer.query import _index_db_path

    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    cache_dir = tmp_path / "cache"
    db_path = _index_db_path(repo.resolve(), cache_dir)
    db_path.parent.mkdir(parents=True)
    _make_mixed_scip_store(db_path)

    dispatcher = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)

    # refs: 1 compiler:scip (from src/a.ts), 1 rule:typescript.call (from src/b.ts),
    # 1 rule:typescript.read (from src/a.ts) -> majority is rule or tie, exceptions carry proof.
    refs_res = dispatcher.dispatch("refs", {"symbol": "src.a.knownHelper", "kind": "all"})
    assert "proof_tier" in refs_res
    tier = refs_res["proof_tier"]
    by_line = {r["line"]: r for r in refs_res["references"]}
    assert by_line[3].get("proof", tier) == "compiler:scip"
    assert by_line[4].get("proof", tier) == "rule:typescript.call"
    assert by_line[6].get("proof", tier) == "rule:typescript.read"
    for r in refs_res["references"]:
        if "proof" in r:
            assert r["proof"] != tier

    # def: TS variable in SCIP file is rule:typescript.def, function is compiler:scip
    def_res = dispatcher.dispatch("def", {"symbol": "src.a.fastVar"})
    assert def_res["proof_tier"] == "rule:typescript.def"
    assert "proof" not in def_res["definitions"][0]

    def_fn = dispatcher.dispatch("def", {"symbol": "src.a.knownHelper"})
    assert def_fn["proof_tier"] == "compiler:scip"
    assert "proof" not in def_fn["definitions"][0]

    # reach (MCP)
    reach_res = dispatcher.dispatch("reach", {"target": "src.a.knownHelper"})
    assert "proof_tier" in reach_res
    for edge in reach_res["edges"]:
        if "proof" in edge:
            assert edge["proof"] != reach_res["proof_tier"]

    # blast_radius (MCP)
    with IndexStore(db_path) as store:
        graph = build_graph(store, repo)
        br = compute_single_target_blast_radius(store.conn, graph, "src.a.knownHelper")
    assert "proof_tier" in br
    for sym in br["impacted_symbols"]:
        if "proof" in sym:
            assert sym["proof"] != br["proof_tier"]

    # CLI parity for def, refs, reach
    for args in (
        ["query", str(repo), "def", "src.a.knownHelper", "--cache-dir", str(cache_dir), "--json"],
        [
            "query",
            str(repo),
            "refs",
            "src.a.knownHelper",
            "--kind",
            "all",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ],
        ["query", str(repo), "reach", "src.a.knownHelper", "--cache-dir", str(cache_dir), "--json"],
    ):
        rc = cli_main(args)
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert "proof_tier" in payload


def test_bundle_missing_rule_id_is_not_invented(tmp_path: Path) -> None:
    graph = {
        "schema_version": 2,
        "generated_at": "2026-01-01T00:00:00Z",
        "repo_root": str(tmp_path),
        "modules": [{"id": "mod:app", "name": "app", "path": "app", "files": 1, "loc": 10}],
        "files": [{"path": "app/main.py", "module_id": "mod:app", "language": "python"}],
        "nodes": [
            {
                "id": "ep:GET:/ok",
                "kind": "entrypoint",
                "label": "GET /ok",
                "module_id": "mod:app",
                "file": "app/main.py",
                "line": 1,
                "symbol": "ok",
                "tier": "tree-sitter",
            }
        ],
        "edges": [],
        "data_stores": [
            {"id": "ds:sqlite", "kind": "sql", "label": "SQLite", "evidence": ["app/main.py:5"]}
        ],
        "external_sinks": [],
        "resources": [
            {
                "id": "res:path:out.db",
                "kind": "path",
                "value": "out.db",
                "writers": [{"path": "app/main.py", "line": 6}],
                "readers": [],
            }
        ],
        "sidecars": [
            {
                "id": "sidecar:redis",
                "name": "redis",
                "image": "redis:7",
                "source": {"path": "docker-compose.yml", "line": 3},
            }
        ],
    }
    overview, chunks, _ = build_bundle(graph, [])
    by_id = {b["id"]: b for b in overview["boundaries"]}
    for bid in ("ds:sqlite", "res:path:out.db", "sidecar:redis"):
        assert by_id[bid]["rule_id"] is None
        assert by_id[bid]["confidence"] != "exact"
        assert all("rule_id" not in ev for ev in by_id[bid]["evidence"])
    for chunk in chunks.values():
        for node in chunk["nodes"]:
            assert node["confidence"] != "exact"


def test_repo_rule_is_labelled_human_and_overrides_builtin(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "views.py").write_text(
        "@custom_ep('/hello')\ndef hello():\n    return 'ok'\n",
        encoding="utf-8",
    )
    (repo / ".arch-indexer.toml").write_text(
        "[[rule]]\n"
        'id = "routes.custom"\n'
        'kind = "entrypoint"\n'
        'entry_kind = "http"\n'
        'label = "Custom route"\n'
        'match = { decorator = "custom_ep" }\n\n'
        "[[rule]]\n"
        'id = "sqlite"\n'
        'kind = "data_store"\n'
        'boundary_kind = "sql"\n'
        'canonical = "custom-sqlite"\n'
        'label = "Custom SQLite"\n'
        'match = { package = "sqlite3" }\n',
        encoding="utf-8",
    )
    from arch_indexer.query import _index_db_path

    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, offline=True, tier2_only=True)
    db_path = _index_db_path(repo.resolve(), cache_dir)
    with IndexStore(db_path) as store:
        eps = store.conn.execute(
            "SELECT id, rule_id FROM entrypoints WHERE rule_id = 'repo:routes.custom'"
        ).fetchall()
        assert len(eps) == 1
        # Simulate pre-change legacy row without repo: prefix
        store.conn.execute(
            "INSERT INTO entrypoints (kind, name, route_or_trigger, "
            "file_path, line, rule_id) "
            "VALUES ('http', 'legacy', '/old', 'app/views.py', 1, 'routes.custom')"
        )
        store.conn.commit()
        removed = store.purge_rule_entrypoints()
        assert removed >= 2
        remaining = store.conn.execute(
            "SELECT id FROM entrypoints WHERE rule_id IN ('repo:routes.custom', 'routes.custom')"
        ).fetchall()
        assert remaining == []

    # Re-index and verify MCP entrypoints shows human:routes.custom
    run_index(repo, cache_dir=cache_dir, offline=True, tier2_only=True, force_full=True)
    dispatcher = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    ep_res = dispatcher.dispatch("entrypoints", {})
    assert any(ep.get("route_proof") == "human:routes.custom" for ep in ep_res["entrypoints"])
    dispatcher.close()

    # Verify repo rule overrides builtin rule with same id
    from arch_indexer.core.graph_rules import classify_token_rule
    from arch_indexer.core.rule_engine import (
        load_builtin_boundary_rules,
        load_rule_overrides,
        merge_boundary_rules,
    )

    cfg = load_rule_overrides(repo)
    merged = merge_boundary_rules(load_builtin_boundary_rules(), cfg.boundary_rules)
    classified = classify_token_rule("sqlite3", rules=merged)
    assert classified is not None
    assert classified[2] == "custom-sqlite"
    assert classified[4] == "repo:sqlite"


def test_cli_refs_via_dispatch_in_scip_file_is_rule_not_compiler(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    from arch_indexer.query import _index_db_path

    db_path = _index_db_path(repo.resolve(), cache_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "src/a.ts",
                    "language": "typescript",
                    "sha256": "1",
                    "line_count": 20,
                    "module": "mod:a",
                    "tier": "scip",
                    "ecosystem": "npm",
                }
            ],
            symbols=[
                {
                    "fqname": "src.a.Port.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/a.ts",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "src.a.Impl.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/a.ts",
                    "start_line": 5,
                    "end_line": 8,
                    "body_sha256": "s2",
                },
            ],
            references=[
                {
                    "symbol_fqname": "src.a.Port.run",
                    "file_path": "src/a.ts",
                    "line": 12,
                    "col": 4,
                    "ref_kind": "call",
                }
            ],
        )
        store.conn.execute(
            "INSERT INTO symbol_relations "
            "(source_fqname, target_fqname, kind, file_path, line, tier) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("src.a.Impl.run", "src.a.Port.run", "overrides", "src/a.ts", 5, "scip"),
        )
        store.conn.commit()

    rc = cli_main(
        [
            "query",
            str(repo),
            "refs",
            "src.a.Impl.run",
            "--via-dispatch",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["proof_tier"] == "rule:typescript.dispatch"
    assert "proof" not in payload["references"][0]


def test_blast_radius_does_not_mutate_cached_graph_index_bounds(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    cache_dir = tmp_path / "cache"
    from arch_indexer.query import _index_db_path

    db_path = _index_db_path(repo.resolve(), cache_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "src/a.ts",
                    "language": "typescript",
                    "sha256": "1",
                    "line_count": 20,
                    "module": "mod:a",
                    "tier": "scip",
                    "ecosystem": "npm",
                },
                {
                    "path": "src/b.ts",
                    "language": "typescript",
                    "sha256": "2",
                    "line_count": 20,
                    "module": "mod:b",
                    "tier": "tree-sitter",
                    "ecosystem": "npm",
                },
            ],
            symbols=[
                {
                    "fqname": "src.a.fnA",
                    "name": "fnA",
                    "kind": "function",
                    "file_path": "src/a.ts",
                    "start_line": 1,
                    "end_line": 5,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "src.b.fnB",
                    "name": "fnB",
                    "kind": "function",
                    "file_path": "src/b.ts",
                    "start_line": 1,
                    "end_line": 5,
                    "body_sha256": "s2",
                },
            ],
        )

    graph = {
        "files": [
            {"path": "src/a.ts", "module_id": "mod:a"},
            {"path": "src/b.ts", "module_id": "mod:b"},
        ],
        "nodes": [
            {"id": "sym:a", "symbol": "src.a.fnA", "file": "src/a.ts", "module_id": "mod:a"},
            {"id": "sym:b", "symbol": "src.b.fnB", "file": "src/b.ts", "module_id": "mod:b"},
        ],
        "edges": [
            {"source": "sym:a", "target": "ds:pg", "file": "src/a.ts"},
            {"source": "sym:b", "target": "ds:pg", "file": "src/b.ts"},
        ],
        "data_stores": [
            {"id": "ds:pg", "boundary": "data_store", "rule_id": "builtin:sql.pg"},
        ],
    }
    graph_path = repo / "docs" / "graph.json"
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text(json.dumps(graph), encoding="utf-8")

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        # First call: 1 SCIP symbol (compiler:scip) + 1 boundary (rule:sql.pg) -> tie-break
        # picks compiler:scip as proof_tier, so ds:pg gets "proof": "rule:sql.pg".
        res_a = handlers.dispatch("blast_radius", {"file_or_symbol": "src.a.fnA"})
        assert res_a["proof_tier"] == "compiler:scip"
        assert res_a["impacted_boundaries"][0]["proof"] == "rule:sql.pg"

        # Second call: 1 tree-sitter symbol (rule:typescript.def) + 1 boundary (rule:sql.pg).
        # Tie-break picks rule:sql.pg as proof_tier, so ds:pg must NOT have a stale "proof" key.
        res_b = handlers.dispatch("blast_radius", {"file_or_symbol": "src.b.fnB"})
        assert res_b["proof_tier"] == "rule:sql.pg"
        assert "proof" not in res_b["impacted_boundaries"][0]
        assert "proof" not in handlers.get_graph_index().bounds["ds:pg"]
    finally:
        handlers.close()


def _run_blast_radius_with_edges(
    tmp_path: Path,
    sym_names: list[str],
    edges: list[tuple[str, str, str, int, str]],
    *,
    seed: str = "app.seed",
    max_nodes: int = 1000,
) -> dict:
    db_path = tmp_path / "index.db"
    files = [
        {
            "path": "src/a.py",
            "language": "python",
            "sha256": "1",
            "line_count": 50,
            "module": "mod:a",
            "tier": "scip",
            "ecosystem": "pypi",
        }
    ]
    symbols = [
        {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": "function",
            "file_path": "src/a.py",
            "start_line": i + 1,
            "end_line": i + 1,
            "body_sha256": f"s{i}",
        }
        for i, fq in enumerate(sym_names)
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(files=files, symbols=symbols)
        store.conn.executemany(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            edges,
        )
        store.conn.commit()
        return compute_single_target_blast_radius(
            store.conn,
            {"nodes": [], "edges": [], "files": []},
            seed,
            max_nodes=max_nodes,
        )


def _sym_proof_map(res: dict) -> dict[str, str]:
    top = res["proof_tier"]
    return {s["fqname"]: s.get("proof", top) for s in res["impacted_symbols"]}


def test_blast_radius_direct_compiler_call(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.direct"],
        [("app.direct", "app.seed", "src/a.py", 10, "call")],
    )
    assert res["proof_tier"] == "compiler:scip"
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.direct": "compiler:scip",
    }


def test_blast_radius_dispatch_registers_boots_edges_only(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.disp", "app.reg", "app.boot"],
        [
            ("app.disp", "app.seed", "src/a.py", 10, "dispatch"),
            ("app.reg", "app.seed", "src/a.py", 11, "registers"),
            ("app.boot", "app.seed", "src/a.py", 12, "boots"),
        ],
    )
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.disp": "rule:python.dispatch",
        "app.reg": "rule:python.registers",
        "app.boot": "rule:python.boots",
    }


def test_blast_radius_compiler_edge_followed_by_dispatch_edge(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.direct", "app.hop_disp"],
        [
            ("app.direct", "app.seed", "src/a.py", 10, "call"),
            ("app.hop_disp", "app.direct", "src/a.py", 20, "dispatch"),
        ],
    )
    assert res["proof_tier"] == "compiler:scip"
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.direct": "compiler:scip",
        "app.hop_disp": "rule:python.dispatch",
    }


def test_blast_radius_reached_both_ways_compiler_wins(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.direct", "app.both"],
        [
            ("app.direct", "app.seed", "src/a.py", 5, "call"),
            ("app.both", "app.seed", "src/a.py", 10, "dispatch"),
            ("app.both", "app.direct", "src/a.py", 11, "call"),
        ],
    )
    assert res["proof_tier"] == "compiler:scip"
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.direct": "compiler:scip",
        "app.both": "compiler:scip",
    }


def test_blast_radius_edge_cutoff_uses_unknown_path_not_shown(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.a", "app.b"],
        [
            ("app.a", "app.seed", "src/a.py", 10, "call"),
            ("app.a", "app.seed", "src/a.py", 11, "call"),
            ("app.a", "app.seed", "src/a.py", 12, "call"),
            ("app.b", "app.seed", "src/a.py", 13, "call"),
        ],
        max_nodes=3,
    )
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.a": "compiler:scip",
        "app.b": "unknown:path_not_shown",
    }


def test_blast_radius_compiler_call_behind_dispatch_edge(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.disp", "app.hop"],
        [
            ("app.disp", "app.seed", "src/a.py", 10, "dispatch"),
            ("app.hop", "app.disp", "src/a.py", 20, "call"),
        ],
    )
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.disp": "rule:python.dispatch",
        "app.hop": "rule:python.dispatch",
    }


def test_blast_radius_two_compiler_calls_behind_dispatch_edge(tmp_path: Path) -> None:
    res = _run_blast_radius_with_edges(
        tmp_path,
        ["app.seed", "app.disp", "app.hop1", "app.hop2"],
        [
            ("app.disp", "app.seed", "src/a.py", 10, "dispatch"),
            ("app.hop1", "app.disp", "src/a.py", 20, "call"),
            ("app.hop2", "app.hop1", "src/a.py", 30, "call"),
        ],
    )
    assert _sym_proof_map(res) == {
        "app.seed": "compiler:scip",
        "app.disp": "rule:python.dispatch",
        "app.hop1": "rule:python.dispatch",
        "app.hop2": "rule:python.dispatch",
    }
