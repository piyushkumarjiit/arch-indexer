# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for JDK HttpServer.createContext entrypoint extraction (P2-05)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.core.rule_engine import evaluate_entrypoint_rules, load_builtin_entrypoint_rules
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import load_graph


def _index_java(tmp_path: Path, body: str) -> tuple[dict, list[dict]]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    code = (
        "package com.acme;\nimport com.sun.net.httpserver.*;\n"
        f"public class Bootstrap {{\n{body}\n}}\n"
    )
    (repo / "src" / "Bootstrap.java").write_text(code, encoding="utf-8")
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    with IndexStore(next(cache.glob("**/index.db"))) as store:
        return load_graph(repo / "docs" / "graph.json"), store.get_entrypoint_records()


def test_unguarded_lambda_and_verb_inferred_method_ref(tmp_path: Path) -> None:
    graph, ep_rows = _index_java(
        tmp_path,
        "  public void start(HttpServer server) {\n"
        '    server.createContext("/health", exchange -> { exchange.close(); });\n'
        '    server.createContext("/api/v1/bootstrap/test", this::handleTest);\n'
        "  }\n"
        "  private void handleTest(HttpExchange exchange) {\n"
        '    if (!"POST".equals(exchange.getRequestMethod())) { return; }\n'
        "  }",
    )
    eps = {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert eps["ep:ANY:/health"]["metadata"]["method"] == "ANY"
    assert eps["ep:POST:/api/v1/bootstrap/test"]["metadata"]["method"] == "POST"
    by_route = {r["route_or_trigger"]: r for r in ep_rows}
    assert by_route["/health"]["method"] is None
    assert (by_route["/api/v1/bootstrap/test"]["symbol_fqname"] or "").endswith("handleTest")


def test_multiple_routes_same_handler_and_negative_control(tmp_path: Path) -> None:
    graph, _ = _index_java(
        tmp_path,
        "  public void start(HttpServer server) {\n"
        '    server.createContext("/bootstrap", this::landing);\n'
        '    server.createContext("/admin", this::landing);\n'
        '    server.createContext("not-a-route", this::landing);\n'
        "  }\n"
        "  private void landing(HttpExchange exchange) {}",
    )
    ep_ids = [n["id"] for n in graph["nodes"] if n["kind"] == "entrypoint"]
    assert "ep:ANY:/bootstrap" in ep_ids and "ep:ANY:/admin" in ep_ids
    assert all("not-a-route" not in eid for eid in ep_ids)
    assert ep_ids.count("ep:ANY:/bootstrap") == 1


def test_paired_call_and_register_facts_deduplicate() -> None:
    rules = [r for r in load_builtin_entrypoint_rules() if r.id == "builtin:jdk-httpserver-context"]
    files = [{"file_path": "src/App.java", "unit_id": "u1"}]
    syms = [
        {
            "fqname": "com.acme.App.landing",
            "name": "landing",
            "kind": "method",
            "file_path": "src/App.java",
            "start_line": 10,
            "end_line": 12,
            "unit_id": "u1",
        }
    ]
    args = json.dumps(
        [
            {"kind": "literal", "text": '"/bootstrap"'},
            {"kind": "ref", "text": "this::landing", "ref_fqname": "com.acme.App.landing"},
        ]
    )
    facts = [
        {
            "kind": k,
            "file_path": "src/App.java",
            "line": 5,
            "col": 4,
            "name_text": "createContext",
            "receiver_text": "server",
            "args_json": args,
        }
        for k in ("call", "register")
    ]
    out = evaluate_entrypoint_rules(
        rules, files=files, symbols=syms, symbol_relations=[], facts=facts
    )
    assert [e["id"] for e in out] == ["ep:ANY:/bootstrap"]
