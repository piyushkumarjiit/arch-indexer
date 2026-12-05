"""Behavioral tests for Java record role detection and entity/config call signal tagging."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.store import IndexStore
from arch_indexer.core.symbol_roles import NOISE_SIGNAL_ROLES, SymbolRole, classify_symbol_roles
from arch_indexer.graph import build_graph


def _sym(
    fq: str,
    kind: str,
    *,
    decs: list[str] | None = None,
    path: str = "",
    signature: str | None = None,
) -> dict:
    row: dict = {
        "fqname": fq,
        "name": fq.rsplit("#", 1)[-1].rsplit(".", 1)[-1],
        "kind": kind,
        "decorators_json": json.dumps(decs or []),
        "file_path": path,
    }
    if signature is not None:
        row["signature"] = signature
    return row


def test_java_record_detected_when_reported_as_class() -> None:
    rec_path = "src/main/java/com/acme/service/WidgetSummary.java"
    symbols = [
        _sym("com.acme.service.WidgetSummary", "class", path=rec_path),
        _sym("com.acme.service.WidgetSummary.displayName", "method", path=rec_path),
        _sym("com.acme.service.WidgetSummary.<init>", "constructor", path=rec_path),
        _sym(
            "com.acme.TokenInfo",
            "class",
            signature="public record TokenInfo(String subject, long expiresAt)",
        ),
        _sym("com.acme.TokenInfo.subject", "method"),
        _sym("com.acme.TokenInfo.TokenInfo", "constructor"),
    ]
    rels = [
        {
            "source_fqname": "com.acme.service.WidgetSummary",
            "target_fqname": "java.lang.Record",
            "kind": "extends",
        }
    ]
    roles = classify_symbol_roles(symbols, rels)

    assert roles["com.acme.service.WidgetSummary"][0] == SymbolRole.DTO_RECORD
    assert roles["com.acme.service.WidgetSummary.displayName"][0] == SymbolRole.DTO_RECORD
    assert roles["com.acme.service.WidgetSummary.<init>"][0] == SymbolRole.DTO_RECORD
    assert roles["com.acme.TokenInfo"][0] == SymbolRole.DTO_RECORD
    assert roles["com.acme.TokenInfo.subject"][0] == SymbolRole.DTO_RECORD
    assert roles["com.acme.TokenInfo.TokenInfo"][0] == SymbolRole.DTO_RECORD
    assert frozenset({SymbolRole.DTO_RECORD, SymbolRole.EXCEPTION}) == NOISE_SIGNAL_ROLES


def test_graph_tags_record_entity_and_non_mutating_config_accessors_as_noise(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/main/java/com/acme/CallerService.java",
                    "language": "java",
                    "sha256": "a" * 64,
                    "size_bytes": 100,
                    "line_count": 30,
                    "module": "com.acme",
                    "tier": "scip",
                },
                {
                    "path": "src/main/java/com/acme/WidgetRecord.java",
                    "language": "java",
                    "sha256": "b" * 64,
                    "size_bytes": 100,
                    "line_count": 10,
                    "module": "com.acme",
                    "tier": "scip",
                },
                {
                    "path": "src/main/java/com/acme/OrderEntity.java",
                    "language": "java",
                    "sha256": "c" * 64,
                    "size_bytes": 100,
                    "line_count": 20,
                    "module": "com.acme",
                    "tier": "scip",
                },
                {
                    "path": "src/main/java/com/acme/AppConfiguration.java",
                    "language": "java",
                    "sha256": "d" * 64,
                    "size_bytes": 100,
                    "line_count": 20,
                    "module": "com.acme",
                    "tier": "scip",
                },
                {
                    "path": "src/main/java/com/acme/BillingService.java",
                    "language": "java",
                    "sha256": "e" * 64,
                    "size_bytes": 100,
                    "line_count": 15,
                    "module": "com.acme",
                    "tier": "scip",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "com.acme.CallerService",
                    "name": "CallerService",
                    "kind": "class",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "start_line": 1,
                    "end_line": 30,
                    "body_sha256": "1" * 64,
                    "decorators_json": json.dumps(["@Service"]),
                },
                {
                    "fqname": "com.acme.CallerService.execute",
                    "name": "execute",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "start_line": 3,
                    "end_line": 25,
                    "body_sha256": "2" * 64,
                },
                {
                    "fqname": "com.acme.WidgetRecord",
                    "name": "WidgetRecord",
                    "kind": "class",
                    "file_path": "src/main/java/com/acme/WidgetRecord.java",
                    "start_line": 1,
                    "end_line": 5,
                    "body_sha256": "3" * 64,
                },
                {
                    "fqname": "com.acme.WidgetRecord.displayName",
                    "name": "displayName",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/WidgetRecord.java",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "4" * 64,
                },
                {
                    "fqname": "com.acme.OrderEntity",
                    "name": "OrderEntity",
                    "kind": "class",
                    "file_path": "src/main/java/com/acme/OrderEntity.java",
                    "start_line": 1,
                    "end_line": 15,
                    "body_sha256": "5" * 64,
                    "decorators_json": json.dumps(["@Entity", "@Table"]),
                },
                {
                    "fqname": "com.acme.OrderEntity.getStatus",
                    "name": "getStatus",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/OrderEntity.java",
                    "start_line": 5,
                    "end_line": 8,
                    "body_sha256": "6" * 64,
                },
                {
                    "fqname": "com.acme.AppConfiguration",
                    "name": "AppConfiguration",
                    "kind": "class",
                    "file_path": "src/main/java/com/acme/AppConfiguration.java",
                    "start_line": 1,
                    "end_line": 20,
                    "body_sha256": "7" * 64,
                    "decorators_json": json.dumps(["@ConfigurationProperties"]),
                },
                {
                    "fqname": "com.acme.AppConfiguration.issuerUrl",
                    "name": "issuerUrl",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/AppConfiguration.java",
                    "start_line": 4,
                    "end_line": 6,
                    "body_sha256": "8" * 64,
                },
                {
                    "fqname": "com.acme.AppConfiguration.setTimeout",
                    "name": "setTimeout",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/AppConfiguration.java",
                    "start_line": 8,
                    "end_line": 10,
                    "body_sha256": "9" * 64,
                },
                {
                    "fqname": "com.acme.AppConfiguration.SetRetries",
                    "name": "SetRetries",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/AppConfiguration.java",
                    "start_line": 12,
                    "end_line": 14,
                    "body_sha256": "c1" * 32,
                },
                {
                    "fqname": "com.acme.AppConfiguration.Settings",
                    "name": "Settings",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/AppConfiguration.java",
                    "start_line": 15,
                    "end_line": 17,
                    "body_sha256": "d1" * 32,
                },
                {
                    "fqname": "com.acme.BillingService",
                    "name": "BillingService",
                    "kind": "class",
                    "file_path": "src/main/java/com/acme/BillingService.java",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "a1" * 32,
                    "decorators_json": json.dumps(["@Service"]),
                },
                {
                    "fqname": "com.acme.BillingService.charge",
                    "name": "charge",
                    "kind": "method",
                    "file_path": "src/main/java/com/acme/BillingService.java",
                    "start_line": 3,
                    "end_line": 6,
                    "body_sha256": "b1" * 32,
                },
            ]
        )
        store.insert_symbol_relations(
            [
                {
                    "source_fqname": "com.acme.WidgetRecord",
                    "target_fqname": "java.lang.Record",
                    "kind": "extends",
                    "file_path": "src/main/java/com/acme/WidgetRecord.java",
                    "line": 1,
                    "tier": "scip",
                }
            ]
        )
        store.insert_references(
            [
                {
                    "symbol_fqname": "com.acme.WidgetRecord.displayName",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 5,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "com.acme.OrderEntity.getStatus",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 7,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "com.acme.AppConfiguration.issuerUrl",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 9,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "com.acme.AppConfiguration.setTimeout",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 11,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "com.acme.AppConfiguration.SetRetries",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 15,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "com.acme.AppConfiguration.Settings",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 17,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "com.acme.BillingService.charge",
                    "file_path": "src/main/java/com/acme/CallerService.java",
                    "line": 13,
                    "col": 10,
                    "ref_kind": "call",
                },
            ]
        )

        graph = build_graph(store, repo, evaluate_rules=False)

    call_edges = {
        e["target"]: e.get("metadata", {})
        for e in graph["edges"]
        if e["kind"] == "calls"
    }
    assert call_edges["sym:com.acme.WidgetRecord.displayName"] == {
        "target_role": "dto_record",
        "signal": "noise",
    }
    assert call_edges["sym:com.acme.OrderEntity.getStatus"] == {
        "target_role": "entity",
        "signal": "noise",
    }
    assert call_edges["sym:com.acme.AppConfiguration.issuerUrl"] == {
        "target_role": "config",
        "signal": "noise",
    }
    assert call_edges["sym:com.acme.AppConfiguration.setTimeout"] == {
        "target_role": "config",
        "signal": "arch",
    }
    assert call_edges["sym:com.acme.AppConfiguration.SetRetries"] == {
        "target_role": "config",
        "signal": "arch",
    }
    assert call_edges["sym:com.acme.AppConfiguration.Settings"] == {
        "target_role": "config",
        "signal": "noise",
    }
    assert call_edges["sym:com.acme.BillingService.charge"] == {
        "target_role": "service",
        "signal": "arch",
    }
