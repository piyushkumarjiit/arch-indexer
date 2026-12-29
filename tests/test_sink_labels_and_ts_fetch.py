# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for dual-property store/queue labels, svc: scoring, TS fetch(var), and inline Express."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.bench.score import compute_totals, format_totals_summary, score_repo
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _index_and_graph(repo: Path, tmp_path: Path) -> dict:
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        return build_graph(store, repo)


def test_s3_kafka_mqtt_carry_dual_properties(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "store.py",
        (
            "import boto3\n"
            "import psycopg2\n"
            "import stripe\n"
            "def run():\n"
            "    s3 = boto3.client('s3')\n"
            "    return s3, psycopg2, stripe\n"
        ),
    )
    _write(
        repo / "package.json",
        '{"dependencies": {"kafkajs": "^2.2.0", "mqtt": "^5.0.0"}}\n',
    )
    _write(
        repo / "mq.ts",
        (
            "import { Kafka } from 'kafkajs';\n"
            "import mqtt from 'mqtt';\n"
            "export function init() { return [new Kafka({ brokers: ['b:9092'] }), mqtt]; }\n"
        ),
    )
    graph = _index_and_graph(repo, tmp_path)
    ds_by_id = {d["id"]: d for d in graph["data_stores"]}
    for bid in ("ds:s3", "ds:kafka", "ds:mqtt"):
        assert bid in ds_by_id, f"missing {bid} in {list(ds_by_id)}"
        assert ds_by_id[bid].get("stores_data") is True
        assert ds_by_id[bid].get("leaves_system") is True

    if "ds:postgres" in ds_by_id:
        assert ds_by_id["ds:postgres"].get("stores_data") is True
        assert ds_by_id["ds:postgres"].get("leaves_system") is False

    ext_all = {s["id"]: s for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:stripe" in ext_all
    assert ext_all["ext:stripe"].get("stores_data") is False
    assert ext_all["ext:stripe"].get("leaves_system") is True


@pytest.mark.parametrize(
    ("canonical", "code", "expected_leaves_system"),
    [
        (
            "gcs",
            "import google.cloud.storage\ndef f(): return google.cloud.storage.Client()\n",
            True,
        ),
        (
            "azure-blob",
            (
                "from azure.storage.blob import BlobServiceClient\n"
                "def f(): return BlobServiceClient('u')\n"
            ),
            True,
        ),
        ("sqs", "import boto3\ndef f(): return boto3.client('sqs')\n", True),
        ("rabbitmq", "import pika\ndef f(): return pika.BlockingConnection()\n", True),
        ("postgres", "import psycopg2\ndef f(): return psycopg2.connect('d')\n", False),
        (
            "filesystem",
            "def f():\n    with open('local.txt', 'w') as fh:\n        fh.write('x')\n",
            False,
        ),
    ],
)
def test_file_stores_queues_and_databases_dual_properties(
    tmp_path: Path, canonical: str, code: str, expected_leaves_system: bool
) -> None:
    repo = tmp_path / "repo"
    _write(repo / "app.py", code)
    graph = _index_and_graph(repo, tmp_path)
    ds_by_id = {d["id"]: d for d in graph["data_stores"]}
    bid = f"ds:{canonical}"
    assert bid in ds_by_id, f"missing {bid} in {list(ds_by_id)}"
    assert ds_by_id[bid].get("stores_data") is True
    assert ds_by_id[bid].get("leaves_system") is expected_leaves_system


def test_score_dual_property_printed_beside_official_without_changing_official(
    tmp_path: Path,
) -> None:
    key_data = {
        "schema_version": "2.2",
        "exhaustive": {"data_stores": True, "external_sinks": True},
        "data_stores": [
            {"id": "DS-1", "canonical": "postgres", "file": "app/db.py"},
            {"id": "DS-2", "canonical": "s3", "file": "app/files.py"},
        ],
        "external_sinks": [
            {"id": "EXT-1", "canonical": "s3", "file": "app/files.py"},
            {"id": "EXT-2", "canonical": "kafka", "file": "app/events.ts"},
        ],
    }
    graph = {
        "files": [
            {"path": "app/db.py", "module_id": "app.db"},
            {"path": "app/files.py", "module_id": "app.files"},
            {"path": "app/events.ts", "module_id": "app.events"},
        ],
        "nodes": [],
        "edges": [],
        "data_stores": [
            {
                "id": "ds:postgres",
                "kind": "sql",
                "label": "PostgreSQL",
                "evidence": ["app/db.py:1"],
                "stores_data": True,
                "leaves_system": False,
            },
            {
                "id": "ds:s3",
                "kind": "filesystem",
                "label": "Amazon S3",
                "evidence": ["app/files.py:1"],
                "stores_data": True,
                "leaves_system": True,
            },
            {
                "id": "ds:kafka",
                "kind": "queue",
                "label": "Kafka",
                "evidence": ["app/events.ts:1"],
                "stores_data": True,
                "leaves_system": True,
            },
        ],
        "external_sinks": [],
        "unlinked_external_sinks": [],
    }
    res = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")
    # Official score must NOT count ds:s3 or ds:kafka under external_sinks.
    assert res["scores"]["external_sinks"]["tp"] == 0
    assert res["scores"]["external_sinks"]["fn"] == 2
    assert res["scores"]["external_sinks"]["recall"] == 0.0

    # Dual-property score counts leaves_system data stores under external_sinks.
    dual = res["dual_property_scores"]["external_sinks"]
    assert dual["tp"] == 2
    assert dual["fn"] == 0
    assert dual["fp"] == 0
    assert dual["recall"] == 1.0

    totals = compute_totals({"r1": res})
    summary = format_totals_summary({"totals": totals})
    assert "external_sinks:" in summary
    assert "leaves_system" in summary
    official_line = next(
        ln for ln in summary.splitlines() if ln.strip().startswith("external_sinks:")
    )
    assert "median=0.0%" in official_line


def test_svc_canonical_counts_as_unknown_host_outside_call(tmp_path: Path) -> None:
    key_data = {
        "schema_version": "2.2",
        "exhaustive": {"external_sinks": True},
        "external_sinks": [
            {"id": "EXT-1", "canonical": "http", "file": "src/Client.java"},
        ],
    }
    graph = {
        "files": [
            {"path": "src/Client.java", "module_id": "src"},
            {"path": "docker-compose.yml", "module_id": ""},
        ],
        "nodes": [],
        "edges": [
            {
                "source": "mod:src",
                "target": "svc:billing-service",
                "kind": "http_request",
                "file": "src/Client.java",
                "line": 5,
            },
            {
                "source": "file:docker-compose.yml",
                "target": "svc:billing-service",
                "kind": "depends_on",
                "file": "docker-compose.yml",
                "line": 10,
            },
            {
                "source": "file:docker-compose.yml",
                "target": "svc:billing-service",
                "kind": "http_request",
                "file": "docker-compose.yml",
                "line": 14,
            },
        ],
        "external_sinks": [],
        "unlinked_external_sinks": [],
    }
    res = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")
    ext = res["scores"]["external_sinks"]
    assert ext["tp"] == 1
    assert ext["fp"] == 0
    assert ext["fn"] == 0


def test_ts_fetch_variable_outside_frontend(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "net.ts",
        (
            "export async function send(url: string, body?: unknown) {\n"
            "  return fetch(url, { method: 'POST', body: JSON.stringify(body) });\n"
            "}\n"
        ),
    )
    _write(
        repo / "a.ts",
        (
            "import { send } from './net';\n"
            "export async function pay() {\n"
            "  return send('https://api.acmebilling.io/pay');\n"
            "}\n"
        ),
    )
    _write(
        repo / "unk.ts",
        "export async function callAny(url: string) { return fetch(url); }\n",
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:host:api.acmebilling.io" in sink_ids
    assert "ext:http" in sink_ids


def test_ts_fetch_relative_url_and_var_stay_own_backend(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "a.ts",
        (
            "export function loadLiteral() { return fetch('/api/items'); }\n"
            "export function loadVar() {\n"
            "  const url = '/api/items';\n"
            "  return fetch(url);\n"
            "}\n"
        ),
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:http" not in sink_ids
    assert not any(sid.startswith("ext:host:") for sid in sink_ids)


def test_ts_fetch_param_and_project_function_not_global_fetch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "param_shadow.ts",
        (
            "export function runWithParam(fetch: (u: string) => unknown) {\n"
            "  return fetch('https://api.acmebilling.io/pay');\n"
            "}\n"
        ),
    )
    _write(
        repo / "fn_shadow.ts",
        (
            "function fetch(u: string) { return u; }\n"
            "export function runWithLocal() {\n"
            "  return fetch('https://api.acmebilling.io/pay');\n"
            "}\n"
        ),
    )
    _write(
        repo / "helper.ts",
        "export function fetch(u: string) { return u; }\n",
    )
    _write(
        repo / "import_shadow.ts",
        (
            "import { fetch } from './helper';\n"
            "export function runWithImport() {\n"
            "  return fetch('https://api.acmebilling.io/pay');\n"
            "}\n"
        ),
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:http" not in sink_ids
    assert "ext:host:api.acmebilling.io" not in sink_ids


def test_ts_class_method_named_fetch_keeps_global_fetch_http_edge(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "ibpt-api.client.ts",
        (
            "export class IbptApiClient {\n"
            "  async fetch(cnpj: string) {\n"
            "    const url = `https://apidoni.ibpt.org.br/api/v1/produtos?cnpj=${cnpj}`;\n"
            "    return fetch(url);\n"
            "  }\n"
            "}\n"
        ),
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:host:apidoni.ibpt.org.br" in sink_ids
    assert any(
        e.get("target") == "ext:host:apidoni.ibpt.org.br" and e.get("kind") == "http_request"
        for e in graph["edges"]
    ), f"missing http_request edge in {graph['edges']}"


def test_ts_fetch_param_shadow_with_repo_external_fetch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "param_shadow.ts",
        (
            "export function runWithParam(fetch: (u: string) => unknown) {\n"
            "  return fetch('https://api.acmebilling.io/pay');\n"
            "}\n"
        ),
    )
    _write(
        repo / "global_fetch.ts",
        "export function runGlobal(url: string) { return fetch(url); }\n",
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:http" in sink_ids
    assert "ext:host:api.acmebilling.io" not in sink_ids
    for sink in graph["external_sinks"] + graph["unlinked_external_sinks"]:
        ev_files = {ev.split(":", 1)[0] for ev in sink.get("evidence", ())}
        assert "param_shadow.ts" not in ev_files


def test_ts_relative_module_const_does_not_shadow_param_or_local(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "shadow.ts",
        (
            "const url = '/api/items';\n"
            "export function callParam(url: string) { return fetch(url); }\n"
            "export function callLocal() {\n"
            "  const url = 'https://api.acmebilling.io/pay';\n"
            "  return fetch(url);\n"
            "}\n"
            "export function callMod() { return fetch(url); }\n"
        ),
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:http" in sink_ids
    assert "ext:host:api.acmebilling.io" in sink_ids


def test_ts_frontend_component_fetch_var_unchanged(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "tsconfig.json", "{}\n")
    _write(
        repo / "App.tsx",
        "export function App({ url }: { url: string }) { return fetch(url); }\n",
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:http" in sink_ids


def test_inline_express_handler_attaches_host_to_synthetic_symbol(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", '{"dependencies": {"express": "^4.18.0"}}\n')
    _write(
        repo / "app.ts",
        (
            "import express from 'express';\n"
            "const app = express();\n"
            "app.get('/x', async (_req, res) => {\n"
            "  await fetch('https://api.acmebilling.io/pay');\n"
            "  res.send('ok');\n"
            "});\n"
        ),
    )
    graph = _index_and_graph(repo, tmp_path)
    sink_ids = {s["id"] for s in graph["external_sinks"] + graph["unlinked_external_sinks"]}
    assert "ext:host:api.acmebilling.io" in sink_ids
    assert any(
        e.get("source") in {"ep:GET:/x", "sym:app.<module>#L3"}
        and e.get("target") == "ext:host:api.acmebilling.io"
        and e.get("kind") == "http_request"
        for e in graph["edges"]
    ), f"missing inline handler edge in {graph['edges']}"
