"""Unit tests for B-0b key schema v2.2 & exhaustive/FE->BE/flow scorers."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.bench import score as score_mod
from arch_indexer.bench.score import (
    compute_totals,
    is_local_os_primitive,
    score_repo,
    validate_key_schema,
)


def _v22_key() -> dict:
    return {
        "schema_version": "2.2",
        "exhaustive": {
            "http_routes": True,
            "entrypoints": True,
            "data_stores": True,
            "external_sinks": True,
        },
        "data_stores": [{"id": "DS-1", "canonical": "postgres", "file": "app/db.py"}],
        "external_sinks": [
            {"id": "EXT-1", "canonical": "ext:api.stripe.com:*", "file": "app/pay.py"}
        ],
        "local_os_primitives": [{"id": "OS-1", "canonical": "subprocess", "file": "app/cli.py"}],
        "fe_be_links": [{"fe_file": "web/Orders.tsx", "method": "POST", "be_path": "/api/orders"}],
        "visual_flows": [
            {"id": "VF-1", "entry": {"method": "POST", "path": "/api/orders"}, "ends_at": "ds:sql"}
        ],
    }


def test_validate_key_schema_v22() -> None:
    assert validate_key_schema(_v22_key()) == []
    v21 = {
        "schema_version": "2.1",
        "exhaustive": {"data_stores": False, "external_sinks": False},
        "external_sinks": [{"id": "EXT-1", "canonical": "subprocess", "file": "app/run.py"}],
    }
    assert validate_key_schema(v21, require_v22=False) == []
    bad = _v22_key()
    bad["schema_version"] = "2.1"
    bad["exhaustive"]["external_sinks"] = False
    bad["external_sinks"].append({"id": "EXT-2", "canonical": "subprocess", "file": "app/run.py"})
    del bad["fe_be_links"], bad["visual_flows"]
    errs = "\n".join(validate_key_schema(bad, require_v22=True))
    for msg in (
        "schema_version",
        "exhaustive.external_sinks",
        "local OS",
        "fe_be_links",
        "visual_flows",
    ):
        assert msg in errs


def test_exhaustive_precision_and_local_os_separation(tmp_path: Path) -> None:
    assert is_local_os_primitive("subprocess") and is_local_os_primitive("ext:filesystem:*")
    assert is_local_os_primitive("libc:gethostname") and not is_local_os_primitive("ext:stripe")
    key = _v22_key()
    key["exhaustive"] = {"data_stores": False, "external_sinks": False}
    files = [
        {"path": f, "module_id": f"mod:{f}"}
        for f in ("app/db.py", "app/pay.py", "app/cli.py", "app/x.py")
    ]
    edges = [
        {"source": "fn:a", "target": t, "file": f}
        for t, f in (
            ("ds:postgres", "app/db.py"),
            ("ds:redis", "app/x.py"),
            ("ext:host:api.stripe.com", "app/pay.py"),
            ("ext:subprocess", "app/cli.py"),
            ("ext:filesystem", "app/x.py"),
        )
    ]
    scores = score_repo(
        key, graph={"files": files, "nodes": [], "edges": edges}, db_path=tmp_path / "x.db"
    )["scores"]
    assert (
        scores["data_stores"]["tp"],
        scores["data_stores"]["fp"],
        scores["data_stores"]["precision"],
    ) == (1, 1, 0.5)
    assert (
        scores["external_sinks"]["tp"],
        scores["external_sinks"]["fp"],
        scores["external_sinks"]["precision"],
    ) == (1, 0, 1.0)
    assert (
        scores["local_os_primitives"]["tp"],
        scores["local_os_primitives"]["fp"],
        scores["local_os_primitives"]["precision"],
    ) == (1, 1, 0.5)


def test_fe_be_links_f1_and_totals(tmp_path: Path) -> None:
    key = _v22_key()
    key["fe_be_links"] = [
        {"fe_file": "web/Orders.tsx", "method": "POST", "be_path": "/api/orders/:id"},
        {"fe_file": "web/Users.tsx", "method": "ANY", "be_path": "/api/users"},
        {"fe_file": "web/Admin.tsx", "method": "DELETE", "be_path": "/api/admin"},
    ]
    nodes = [
        {
            "id": f"ep:{m}:{r}",
            "kind": "entrypoint",
            "metadata": {"kind": "http", "method": m, "route": r},
        }
        for m, r in (("POST", "/api/orders/{id}"), ("GET", "/api/users"), ("GET", "/api/bogus"))
    ]
    edges = [
        {"source": "fe", "target": tgt, "kind": "http_request", "file": fp}
        for tgt, fp in (
            ("ep:POST:/api/orders/{id}", "web/Orders.tsx"),
            ("ep:GET:/api/users", "web/Users.tsx"),
            ("ep:GET:/api/bogus", "web/Other.tsx"),
            ("ep:GET:/api/bogus", "examples/demo.tsx"),
        )
    ]
    res = score_repo(
        key, graph={"files": [], "nodes": nodes, "edges": edges}, db_path=tmp_path / "x.db"
    )
    fb = res["scores"]["fe_be_links"]
    assert (fb["tp"], fb["fp"], fb["fn"]) == (2, 1, 1)
    assert fb["f1"] == pytest.approx(2 / 3, abs=1e-4)
    totals = compute_totals({"r1": res})["categories"]["fe_be_links"]
    assert totals["micro_f1"] == pytest.approx(2 / 3, abs=1e-4)


def test_visual_flows_denominator_scorer(tmp_path: Path) -> None:
    key = _v22_key()
    key["visual_flows"] = [
        {
            "id": "VF-1",
            "entry": {"method": "POST", "path": "/api/orders/:id"},
            "ends_at": "ds:sql",
            "via": ["createOrder"],
        },
        {
            "id": "VF-2",
            "entry": {"symbol": "syncJob", "file": "app/jobs.py"},
            "ends_at": "ext:stripe",
        },
        {"id": "VF-3", "entry": {"method": "GET", "path": "/api/health"}, "ends_at": "ds:redis"},
    ]
    overview = {
        "flows": [
            {
                "id": "flow:1",
                "entry_id": "ep:POST:/api/orders/{id}",
                "steps": [
                    {"node_id": "ep:POST:/api/orders/{id}", "file": "app/routes.py"},
                    {"node_id": "sym:app.orders.createOrder", "file": "app/orders.py"},
                    {"node_id": "ds:sqlalchemy", "file": "app/db.py"},
                ],
                "ends_at": "ds:sqlalchemy",
                "end_reason": "boundary",
            },
            {
                "id": "flow:2",
                "entry_id": "ep:job:syncJob",
                "steps": [{"node_id": "sym:app.jobs.syncJob", "file": "app/jobs.py"}],
                "ends_at": "sym:app.jobs.syncJob",
                "end_reason": "no-outgoing-edges",
            },
        ]
    }
    vf = score_repo(
        key,
        graph={"files": [], "nodes": [], "edges": []},
        db_path=tmp_path / "x.db",
        overview_payload=overview,
    )["scores"]["visual_flows"]
    assert (vf["tp"], vf["fp"], vf["fn"], vf["denominator"]) == (1, 0, 2, 3)
    assert vf["recall"] == pytest.approx(1 / 3, abs=1e-4) and vf["precision"] is None


def test_visual_flows_real_graph_and_edge_cases(tmp_path: Path) -> None:
    key = _v22_key()
    key["fe_be_links"] = [
        {"fe_file": "web/Health.tsx", "method": "GET", "be_path": "/health"},
    ]
    key["visual_flows"] = [
        {
            "id": "VF-EXT-HOST",
            "entry": {"method": "POST", "path": "/pay"},
            "ends_at": "ext:api.stripe.com:*",
        },
        {
            "id": "VF-CROSS-PFX",
            "entry": {"method": "GET", "path": "/cache"},
            "ends_at": "ext:redis",
        },
        {
            "id": "VF-JOB",
            "entry": {"symbol": "syncJob", "file": "app/jobs.py"},
            "ends_at": "ext:host:api.stripe.com",
        },
        {
            "id": "VF-STEPS-ONLY",
            "entry": "ep:GET:/health",
            "steps": ["sym:check_db", "ds:postgres"],
        },
        {
            "id": "VF-NO-OUTGOING",
            "entry": "ep:GET:/empty",
            "steps": ["ep:GET:/empty"],
        },
    ]
    nodes = [
        {
            "id": "ep:POST:/pay",
            "kind": "entrypoint",
            "file": "app/pay.py",
            "line": 1,
            "metadata": {"kind": "http", "method": "POST", "route": "/pay"},
        },
        {
            "id": "ep:GET:/cache",
            "kind": "entrypoint",
            "file": "app/cache.py",
            "line": 1,
            "metadata": {"kind": "http", "method": "GET", "route": "/cache"},
        },
        {
            "id": "ep:job:syncJob",
            "kind": "entrypoint",
            "file": "app/jobs.py",
            "line": 1,
            "metadata": {"kind": "job"},
        },
        {
            "id": "ep:GET:/health@app/health.py:5",
            "kind": "entrypoint",
            "file": "app/health.py",
            "line": 5,
            "metadata": {"kind": "http"},
        },
        {
            "id": "ep:GET:/empty",
            "kind": "entrypoint",
            "file": "app/empty.py",
            "line": 1,
            "metadata": {"kind": "http", "method": "GET", "route": "/empty"},
        },
        {"id": "sym:check_db", "kind": "symbol", "file": "app/health.py", "line": 10},
        {"id": "ext:host:api.stripe.com", "kind": "external", "file": "app/pay.py", "line": 2},
        {"id": "ds:redis", "kind": "data_store", "file": "app/cache.py", "line": 2},
        {"id": "ds:postgres", "kind": "data_store", "file": "app/health.py", "line": 12},
    ]
    edges = [
        {"source": "ep:POST:/pay", "target": "ext:host:api.stripe.com", "kind": "calls"},
        {"source": "ep:GET:/cache", "target": "ds:redis", "kind": "calls"},
        {"source": "ep:job:syncJob", "target": "ext:host:api.stripe.com", "kind": "calls"},
        {"source": "ep:GET:/health@app/health.py:5", "target": "sym:check_db", "kind": "calls"},
        {"source": "sym:check_db", "target": "ds:postgres", "kind": "calls"},
        {
            "source": "fe",
            "target": "ep:GET:/health@app/health.py:5",
            "kind": "http_request",
            "file": "web/Health.tsx",
        },
    ]
    res = score_repo(
        key,
        graph={"files": [], "nodes": nodes, "edges": edges},
        db_path=tmp_path / "x.db",
        overview_payload={"flow_index": []},
    )
    assert res["scores"]["fe_be_links"]["tp"] == 1
    vf = res["scores"]["visual_flows"]
    assert (vf["tp"], vf["fn"], vf["denominator"]) == (3, 2, 5)


def test_flow_ends_rejects_non_boundary_symbol_and_preserves_at_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _v22_key()
    key["fe_be_links"] = [
        {"fe_file": "web/Profile.tsx", "method": "GET", "be_path": "/users/@me"},
    ]
    key["visual_flows"] = [
        {
            "id": "VF-NON-BOUNDARY",
            "entry": {"method": "POST", "path": "/charge"},
            "ends_at": "ext:stripe",
        },
        {
            "id": "VF-AT-PATH",
            "entry": {"method": "GET", "path": "/users/@me"},
            "ends_at": "ds:postgres",
        },
        {
            "id": "VF-AT-ID",
            "entry": "ep:GET:/users/@me",
            "ends_at": "ds:postgres",
        },
    ]
    nodes = [
        {
            "id": "ep:POST:/charge",
            "kind": "entrypoint",
            "file": "app/pay.py",
            "line": 1,
            "metadata": {"kind": "http", "method": "POST", "route": "/charge"},
        },
        {"id": "sym:stripe", "kind": "symbol", "file": "app/pay.py", "line": 5},
        {
            "id": "ep:GET:/users/@me@app/users.py:10",
            "kind": "entrypoint",
            "file": "app/users.py",
            "line": 10,
            "metadata": {"kind": "http"},
        },
        {"id": "ds:postgres", "kind": "data_store", "file": "app/users.py", "line": 20},
    ]
    edges = [
        {"source": "ep:POST:/charge", "target": "sym:stripe", "kind": "calls"},
        {"source": "ep:GET:/users/@me@app/users.py:10", "target": "ds:postgres", "kind": "calls"},
        {
            "source": "fe",
            "target": "ep:GET:/users/@me@app/users.py:10",
            "kind": "http_request",
            "file": "web/Profile.tsx",
        },
    ]
    res = score_repo(
        key,
        graph={"files": [], "nodes": nodes, "edges": edges},
        db_path=tmp_path / "x.db",
    )
    assert res["scores"]["fe_be_links"]["tp"] == 1
    vf = res["scores"]["visual_flows"]
    assert (vf["tp"], vf["fn"], vf["denominator"]) == (2, 1, 3)

    v21_key = {"schema_version": "2.1", "exhaustive": {}}

    def _boom(_graph: dict) -> list:
        raise AssertionError("build_flows should not run when visual_flows is empty")

    monkeypatch.setattr(score_mod, "build_flows", _boom)
    res_no_vf = score_repo(
        v21_key,
        graph={"files": [], "nodes": nodes, "edges": edges},
        db_path=tmp_path / "x.db",
    )
    assert res_no_vf["scores"]["visual_flows"]["denominator"] == 0
