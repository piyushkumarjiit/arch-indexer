"""Rules with ``request_calls`` emit boundary edges only for the calls that issue requests.

Cases are reduced from ACP: request builders in `OtdsRestClient.buildRequest` and
`HashicorpVaultSecretProvider.request` (audit FPs #15/#20), raw JDBC in
`AcpBootstrapSettingsWriter.testDatabase` / `AcpFirstRunBootstrap.quotedLiteral` (DS-34/35),
and `ResultSet`/`Timestamp` value handling that must stay out of `ds:jdbc` evidence.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from arch_indexer.graph import build_graph
from arch_indexer.graph_rules import classify_token_rule
from arch_indexer.rule_engine import _parse_boundary_rule
from arch_indexer.store import IndexStore


def _graph(
    tmp_path: Path, path: str, methods: dict[str, tuple[int, int]], calls: list[tuple[int, str]]
):
    repo = tmp_path / "repo"
    repo.mkdir()
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": path,
                    "language": "java",
                    "sha256": "e" * 64,
                    "line_count": 200,
                    "module": "mod.boot",
                    "tier": "scip",
                    "ecosystem": "maven",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": fqname,
                    "name": fqname.rsplit(".", 1)[-1],
                    "kind": "method",
                    "file_path": path,
                    "start_line": start,
                    "end_line": end,
                    "body_sha256": "e" * 64,
                }
                for fqname, (start, end) in methods.items()
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": path,
                    "line": line,
                    "raw_symbol": token,
                    "language": "java",
                    "ref_kind": "call",
                }
                for line, token in calls
            ]
        )
        return build_graph(store, repo)


def _boundary_edges(graph: dict[str, Any]) -> set[tuple[str, str, int]]:
    return {
        (edge["source"].rsplit(".", 1)[-1], edge["target"], edge["line"])
        for edge in graph["edges"]
        if edge["target"].startswith(("ext:", "ds:"))
    }


def _evidence(graph: dict[str, Any], key: str) -> set[str]:
    return {
        site
        for record in graph.get(key, []) + graph.get(f"unlinked_{key}", [])
        for site in record.get("evidence", ())
    }


def test_http_request_builders_are_evidence_only_and_send_emits_the_edge_acp_otds(
    tmp_path: Path,
) -> None:
    path = "src/OtdsRestClient.java"
    owner = "com.acme.otds.OtdsRestClient"
    graph = _graph(
        tmp_path,
        path,
        {f"{owner}.buildRequest": (80, 90), f"{owner}.send": (65, 74)},
        [
            (82, "java.net.http.HttpRequest.newBuilder"),
            (84, "java.net.http.HttpRequest.Builder.header"),
            (86, "java.net.http.HttpRequest.Builder.build"),
            (67, "java.net.http.HttpClient.send"),
        ],
    )
    assert _boundary_edges(graph) == {("send", "ext:http", 67)}
    assert {f"{path}:82", f"{path}:84", f"{path}:86", f"{path}:67"} <= _evidence(
        graph, "external_sinks"
    )


def test_raw_jdbc_get_connection_and_prepare_statement_are_jdbc_datastore_acp_bootstrap(
    tmp_path: Path,
) -> None:
    path = "src/AcpFirstRunBootstrap.java"
    owner = "com.acme.boot.AcpFirstRunBootstrap"
    graph = _graph(
        tmp_path,
        path,
        {
            f"{owner}.testDatabase": (520, 540),
            f"{owner}.quotedLiteral": (634, 642),
            f"{owner}.configure": (600, 610),
        },
        [
            (524, "java.sql.DriverManager.getConnection"),
            (635, "java.sql.Connection.prepareStatement"),
            (639, "java.sql.ResultSet.getString"),
            (602, "java.sql.Connection.setAutoCommit"),
            (605, "java.sql.Timestamp.valueOf"),
        ],
    )
    assert _boundary_edges(graph) == {
        ("testDatabase", "ds:jdbc", 524),
        ("quotedLiteral", "ds:jdbc", 635),
    }
    evidence = _evidence(graph, "data_stores")
    assert f"{path}:602" in evidence
    assert f"{path}:639" not in evidence
    assert f"{path}:605" not in evidence


def test_rules_without_request_calls_keep_every_call_edge_spring_jdbc(tmp_path: Path) -> None:
    path = "src/AuditJdbcStore.java"
    owner = "com.acme.audit.AuditJdbcStore"
    graph = _graph(
        tmp_path,
        path,
        {f"{owner}.count": (10, 20)},
        [(12, "org.springframework.jdbc.core.JdbcTemplate.queryForObject")],
    )
    assert _boundary_edges(graph) == {("count", "ds:jdbc", 12)}


def test_class_anchored_package_rules_match_mixed_case_tokens() -> None:
    rule = _parse_boundary_rule(
        {
            "id": "repo:acme-store",
            "kind": "data_store",
            "boundary_kind": "sql",
            "canonical": "acme",
            "label": "Acme store",
            "match": {"package": "com.acme.StoreClient", "anchor": "root"},
        },
        source="repo",
    )
    assert classify_token_rule("com.acme.StoreClient.save", rules=[rule]) is not None
    assert classify_token_rule("com.acme.StoreClientFactory.create", rules=[rule]) is None
    assert classify_token_rule("java.sql.Timestamp.valueOf", ecosystem="maven") is None
