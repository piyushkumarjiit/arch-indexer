# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shared SARIF 2.1.0 export across check-arch, pr-check, and dataflow."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.checks.arch import ArchCheckReport
from arch_indexer.cli import EXIT_OK, EXIT_VALIDATION_FAILED, main
from arch_indexer.sarif_export import (
    SARIF_SCHEMA,
    SARIF_VERSION,
    arch_report_to_sarif,
    dataflow_rows_to_sarif,
    format_arch_report_sarif,
    format_dataflow_sarif,
    format_pr_check_sarif,
    normalize_sarif_uri,
)


def _assert_valid_sarif_envelope(doc: dict[str, Any]) -> list[dict[str, Any]]:
    assert doc["$schema"] == SARIF_SCHEMA
    assert doc["version"] == SARIF_VERSION
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "arch-indexer"
    assert isinstance(driver["version"], str) and driver["version"]
    assert driver["informationUri"].startswith("https://")
    rules_by_id = {r["id"]: r for r in driver["rules"]}
    assert len(rules_by_id) == len(driver["rules"])
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert rule["properties"]["tags"]

    results = run["results"]
    for res in results:
        assert res["ruleId"] in rules_by_id
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        assert res["partialFingerprints"]["primaryLocationLineHash"]
        for loc in res["locations"]:
            phys = loc["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]
            assert not uri.startswith("/")
            assert ".." not in uri.split("/")
            assert "\\" not in uri
            assert phys["region"]["startLine"] >= 1
    return results


def test_check_arch_sarif_schema_rules_and_exit_codes(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    secret_value = "ghp_SuperSecretTokenValue1234567890"
    report = ArchCheckReport(
        modules_checked=3,
        entrypoints_checked=2,
        forbid_rules_checked=1,
        cycles=[
            {
                "cycle": ["mod:a", "mod:b", "mod:a"],
                "edges": [
                    {"evidence": [{"file": "src/a.py", "line": 12, "kind": "calls"}]},
                ],
            }
        ],
        dead_modules=[
            {
                "module_id": "mod:dead",
                "path": "src/dead",
                "language": "python",
                "file_count": 1,
            }
        ],
        orphan_entrypoints=[
            {
                "node_id": "ep:GET:/orphan",
                "file": "src/routes.py",
                "line": 0,
                "module_id": "mod:routes",
            }
        ],
        rule_violations=[
            {
                "rule": "part:ui -> ds:postgres",
                "source_node": "mod:ui",
                "target_node": "ds:postgres",
                "edge_kind": "reads",
                "file": "src/ui/page.py",
                "line": 44,
            }
        ],
        ai_audit={
            "potential_secrets": [
                {"kind": "github_pat", "file": "src/config.py", "line": 7, "snippet": secret_value}
            ],
            "unprotected_mutating_routes": [
                {
                    "method": "POST",
                    "route": "/admin/reset",
                    "symbol_fqname": "app.reset",
                    "file": "src/admin.py",
                    "line": 19,
                }
            ],
            "dead_fe_routes": [
                {
                    "method": "GET",
                    "route": "/api/missing",
                    "file": "src/fe.ts",
                    "line": 31,
                }
            ],
            "unwired_handlers": [
                {
                    "method": "POST",
                    "route": "/internal/sync",
                    "symbol_fqname": "app.sync",
                    "file": "src/sync.py",
                    "line": 55,
                }
            ],
        },
    )

    monkeypatch.setattr("arch_indexer.checks.arch.check_arch", lambda *a, **kw: report)

    rc_fail = main(["check-arch", str(tmp_path), "--ai-audit", "--format", "sarif"])
    assert rc_fail == EXIT_VALIDATION_FAILED
    out_fail = capsys.readouterr().out
    assert secret_value not in out_fail

    doc = json.loads(out_fail)
    results = _assert_valid_sarif_envelope(doc)
    by_rule = {r["ruleId"]: r for r in results}
    assert set(by_rule) == {
        "FORBIDDEN_DEPENDENCY",
        "DEPENDENCY_CYCLE",
        "DEAD_MODULE",
        "ORPHAN_ENTRYPOINT",
        "POTENTIAL_SECRET",
        "UNPROTECTED_MUTATING_ROUTE",
        "DEAD_FE_ROUTE",
        "UNWIRED_HANDLER",
    }
    assert by_rule["FORBIDDEN_DEPENDENCY"]["level"] == "error"
    assert by_rule["DEPENDENCY_CYCLE"]["level"] == "warning"
    assert by_rule["DEAD_MODULE"]["level"] == "warning"
    assert by_rule["ORPHAN_ENTRYPOINT"]["level"] == "note"
    assert by_rule["POTENTIAL_SECRET"]["level"] == "error"
    assert by_rule["UNPROTECTED_MUTATING_ROUTE"]["level"] == "error"
    assert by_rule["DEAD_FE_ROUTE"]["level"] == "warning"
    assert by_rule["UNWIRED_HANDLER"]["level"] == "note"
    assert by_rule["POTENTIAL_SECRET"]["message"]["text"] == (
        "Potential github_pat secret detected in src/config.py:7"
    )
    assert (
        by_rule["ORPHAN_ENTRYPOINT"]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    )

    rc_pass = main(
        ["check-arch", str(tmp_path), "--ai-audit", "--format", "sarif", "--fail-on", "none"]
    )
    assert rc_pass == EXIT_OK
    _ = capsys.readouterr()


def test_pr_check_sarif_stdout_and_sarif_out_on_gate_trip(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    fake_report = {
        "schema_version": "1.0",
        "findings": [
            {
                "finding_id": "abc123def456",
                "category": "NEW_POTENTIAL_SECRET",
                "severity": "high",
                "in_diff": True,
                "file": "/abs/repo/src/secrets.py",
                "line": 0,
                "symbol": "",
                "message": "Potential stripe_secret secret detected in src/secrets.py:0",
                "details": {"kind": "stripe_secret"},
                "suppressed": False,
                "suppression_reason": None,
            },
            {
                "finding_id": "med789000111",
                "category": "NEW_DEAD_FE_ROUTE",
                "severity": "medium",
                "in_diff": False,
                "file": "web/client.ts",
                "line": 22,
                "symbol": "",
                "message": "Unmatched frontend call GET /v1/ghost",
                "details": {},
                "suppressed": False,
                "suppression_reason": None,
            },
            {
                "finding_id": "low222333444",
                "category": "NEW_UNWIRED_HANDLER",
                "severity": "low",
                "in_diff": True,
                "file": "api/views.py",
                "line": 14,
                "symbol": "api.views.ping",
                "message": "Unwired handler",
                "details": {},
                "suppressed": False,
                "suppression_reason": None,
            },
            {
                "finding_id": "sup999888777",
                "category": "NEW_FORBIDDEN_DEPENDENCY",
                "severity": "high",
                "in_diff": True,
                "file": "src/bad.py",
                "line": 9,
                "symbol": "bad",
                "message": "Suppressed",
                "details": {},
                "suppressed": True,
                "suppression_reason": "finding_id",
            },
        ],
        "summary": {"passed": False},
    }
    monkeypatch.setattr("arch_indexer.cli.run_pr_check", lambda *a, **kw: fake_report)

    sarif_out = tmp_path / "nested" / "pr-check.sarif"
    rc = main(
        [
            "pr-check",
            str(tmp_path),
            "--base",
            "main",
            "--format",
            "sarif",
            "--sarif-out",
            str(sarif_out),
            "--fail-on",
            "high",
        ]
    )
    assert rc == EXIT_VALIDATION_FAILED
    stdout = capsys.readouterr().out
    assert sarif_out.is_file()
    assert sarif_out.read_text(encoding="utf-8") == stdout

    doc = json.loads(stdout)
    results = _assert_valid_sarif_envelope(doc)
    assert len(results) == 3
    by_id = {r["partialFingerprints"]["archIndexerFindingId"]: r for r in results}
    assert "sup999888777" not in by_id
    assert by_id["abc123def456"]["level"] == "error"
    assert by_id["abc123def456"]["properties"] == {"in_diff": True}
    assert by_id["abc123def456"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "abs/repo/src/secrets.py"
    )
    assert by_id["abc123def456"]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert by_id["med789000111"]["level"] == "warning"
    assert by_id["med789000111"]["properties"] == {"in_diff": False}
    assert by_id["low222333444"]["level"] == "note"


def test_dataflow_sarif_emits_code_flows_from_path_json(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    rows = [
        {
            "id": "df:1",
            "tool": "opengrep",
            "tool_version": "1.0.0",
            "rule_id": "",
            "entry_id": "ep:POST:/orders",
            "source_fqname": "app.create_order",
            "source_file": "/host/repo/../src/routes.py",
            "source_line": 0,
            "sink_fqname": "db.execute",
            "sink_file": "src\\db\\repo.py",
            "sink_line": 42,
            "sink_boundary_id": "ds:postgres",
            "path_json": json.dumps(
                [
                    {
                        "file": "/host/repo/src/routes.py",
                        "line": 0,
                        "col": 0,
                        "fqname": "app.create_order",
                        "note": "entry",
                    },
                    {
                        "file": "src/../src/service.py",
                        "line": 18,
                        "col": 5,
                        "fqname": "service.save",
                        "note": "call",
                    },
                    {
                        "file": "src\\db\\repo.py",
                        "line": 42,
                        "col": 9,
                        "fqname": "db.execute",
                        "note": "sink",
                    },
                ]
            ),
            "sarif_fingerprint": "dfprint123",
        }
    ]
    monkeypatch.setattr(
        "arch_indexer.cli.run_dataflow",
        lambda *a, **kw: {
            "tool": "opengrep",
            "tool_version": "1.0.0",
            "edge_count": len(rows),
            "json_path": tmp_path / "dataflow.v1.json",
            "js_path": tmp_path / "dataflow.v1.js",
            "rows": rows,
        },
    )

    sarif_out = tmp_path / "df.sarif"
    rc = main(["dataflow", str(tmp_path), "--format", "sarif", "--sarif-out", str(sarif_out)])
    assert rc == EXIT_OK
    stdout = capsys.readouterr().out
    assert sarif_out.read_text(encoding="utf-8") == stdout

    doc = json.loads(stdout)
    results = _assert_valid_sarif_envelope(doc)
    assert len(results) == 1
    res = results[0]
    assert res["ruleId"] == "arch-dataflow.ds:postgres"
    assert res["level"] == "warning"
    assert res["partialFingerprints"]["archIndexerDataflowFingerprint"] == "dfprint123"
    flow_locs = res["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(flow_locs) == 3
    uris = [loc["location"]["physicalLocation"]["artifactLocation"]["uri"] for loc in flow_locs]
    lines = [loc["location"]["physicalLocation"]["region"]["startLine"] for loc in flow_locs]
    assert uris == ["host/repo/src/routes.py", "src/service.py", "src/db/repo.py"]
    assert lines == [1, 18, 42]
    assert "startColumn" not in flow_locs[0]["location"]["physicalLocation"]["region"]
    assert flow_locs[1]["location"]["physicalLocation"]["region"]["startColumn"] == 5

    assert normalize_sarif_uri("../../etc/passwd") == "etc/passwd"
    assert normalize_sarif_uri("src/../src/service.py") == "src/service.py"
    assert normalize_sarif_uri("/host/repo/../src/routes.py") == "host/src/routes.py"
    assert normalize_sarif_uri("a/b/../..") == "."
    assert normalize_sarif_uri("") == "."
    assert dataflow_rows_to_sarif([])["runs"][0]["results"] == []


def test_sarif_output_is_byte_deterministic() -> None:
    report_a = ArchCheckReport(
        modules_checked=2,
        entrypoints_checked=1,
        forbid_rules_checked=1,
        dead_modules=[
            {"module_id": "mod:b", "path": "src/b", "language": "python"},
            {"module_id": "mod:a", "path": "src/a", "language": "python"},
        ],
        rule_violations=[
            {
                "rule": "r1",
                "source_node": "mod:x",
                "target_node": "ds:db",
                "edge_kind": "reads",
                "file": "src/x.py",
                "line": 10,
            }
        ],
    )
    report_b = ArchCheckReport(
        modules_checked=2,
        entrypoints_checked=1,
        forbid_rules_checked=1,
        dead_modules=list(reversed(report_a.dead_modules)),
        rule_violations=list(report_a.rule_violations),
    )
    assert format_arch_report_sarif(report_a) == format_arch_report_sarif(report_b)
    assert arch_report_to_sarif(report_a) == arch_report_to_sarif(report_b)

    pr_report = {
        "findings": [
            {
                "finding_id": "f2",
                "category": "NEW_DEAD_MODULE",
                "severity": "medium",
                "in_diff": True,
                "file": "src/b.py",
                "line": 1,
                "message": "b",
                "suppressed": False,
            },
            {
                "finding_id": "f1",
                "category": "NEW_DEAD_MODULE",
                "severity": "medium",
                "in_diff": True,
                "file": "src/a.py",
                "line": 1,
                "message": "a",
                "suppressed": False,
            },
        ]
    }
    pr_report_rev = {"findings": list(reversed(pr_report["findings"]))}
    assert format_pr_check_sarif(pr_report) == format_pr_check_sarif(pr_report_rev)

    df_rows = [
        {
            "id": "2",
            "entry_id": "ep:2",
            "sink_boundary_id": "ds:pg",
            "sink_file": "b.py",
            "sink_line": 2,
        },
        {
            "id": "1",
            "entry_id": "ep:1",
            "sink_boundary_id": "ds:pg",
            "sink_file": "a.py",
            "sink_line": 1,
        },
    ]
    assert format_dataflow_sarif(df_rows) == format_dataflow_sarif(list(reversed(df_rows)))


def test_dataflow_sarif_shared_rule_id_and_sink_line_pairing() -> None:
    shared_rule_rows = [
        {
            "id": "1",
            "rule_id": "joern.reachableByFlows",
            "entry_id": "ep:1",
            "sink_boundary_id": "ds:redis",
            "source_file": "src/routes.py",
            "source_line": 25,
            "sink_file": "src/cache.py",
            "sink_line": 0,
        },
        {
            "id": "2",
            "rule_id": "joern.reachableByFlows",
            "entry_id": "ep:2",
            "sink_boundary_id": "ds:postgres",
            "source_file": "src/routes.py",
            "source_line": 30,
            "sink_file": "",
            "sink_line": 0,
        },
    ]
    doc_fwd = dataflow_rows_to_sarif(shared_rule_rows)
    doc_rev = dataflow_rows_to_sarif(list(reversed(shared_rule_rows)))
    assert doc_fwd == doc_rev

    rules = doc_fwd["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 1
    assert rules[0]["shortDescription"]["text"] == (
        "Taint dataflow path from entrypoint to sink boundaries (ds:postgres, ds:redis)"
    )

    by_entry = {r["properties"]["entry_id"]: r for r in doc_fwd["runs"][0]["results"]}
    ep1_loc = by_entry["ep:1"]["locations"][0]["physicalLocation"]
    assert ep1_loc["artifactLocation"]["uri"] == "src/cache.py"
    assert ep1_loc["region"]["startLine"] == 1

    ep2_loc = by_entry["ep:2"]["locations"][0]["physicalLocation"]
    assert ep2_loc["artifactLocation"]["uri"] == "src/routes.py"
    assert ep2_loc["region"]["startLine"] == 30


def test_pr_check_sarif_includes_login_and_boundary_categories() -> None:
    from arch_indexer.sarif_export import pr_check_to_sarif

    report = {
        "schema_version": "1.0",
        "findings": [
            {
                "finding_id": "111111111111",
                "category": "ROUTE_LOST_AUTH",
                "severity": "high",
                "in_diff": True,
                "file": "app/routes.py",
                "line": 12,
                "symbol": "app.routes.secret",
                "message": "GET /secret lost login check",
                "details": {},
                "suppressed": False,
            },
            {
                "finding_id": "222222222222",
                "category": "NEW_OPEN_ROUTE",
                "severity": "medium",
                "in_diff": True,
                "file": "app/routes.py",
                "line": 20,
                "symbol": "app.routes.open_ep",
                "message": "New open route POST /open",
                "details": {},
                "suppressed": False,
            },
            {
                "finding_id": "333333333333",
                "category": "ROUTE_AUTH_UNPROVEN",
                "severity": "low",
                "in_diff": True,
                "file": "app/routes.py",
                "line": 30,
                "symbol": "app.routes.dyn",
                "message": "GET /dyn could not prove login on head (unresolved_guard)",
                "details": {},
                "suppressed": False,
            },
            {
                "finding_id": "444444444444",
                "category": "NEW_DATA_STORE",
                "severity": "low",
                "in_diff": True,
                "file": "app/cache.py",
                "line": 0,
                "symbol": "",
                "message": "New data store introduced: Redis (ds:redis)",
                "details": {},
                "suppressed": False,
            },
            {
                "finding_id": "555555555555",
                "category": "NEW_EXTERNAL_CALL",
                "severity": "low",
                "in_diff": True,
                "file": "app/pay.py",
                "line": 0,
                "symbol": "",
                "message": "New external service call introduced: Stripe (ext:stripe)",
                "details": {},
                "suppressed": False,
            },
        ],
    }
    doc = pr_check_to_sarif(report)
    results = _assert_valid_sarif_envelope(doc)
    levels = {r["ruleId"]: r["level"] for r in results}
    assert levels == {
        "ROUTE_LOST_AUTH": "error",
        "NEW_OPEN_ROUTE": "warning",
        "ROUTE_AUTH_UNPROVEN": "note",
        "NEW_DATA_STORE": "note",
        "NEW_EXTERNAL_CALL": "note",
    }
