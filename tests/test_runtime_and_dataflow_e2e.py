# SPDX-License-Identifier: FSL-1.1-ALv2
"""Offline end-to-end tests for runtime OTLP overlay and Opengrep SARIF dataflow."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_OK, main
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.dataflow import runner
from arch_indexer.dataflow.export import export_dataflow
from arch_indexer.dataflow.sarif import normalise_sarif

_APP_PY = """\
import sqlite3
from fastapi import FastAPI

app = FastAPI()


def query_items(q: str) -> list[str]:
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT name FROM items WHERE name = '{q}'")
    return [row[0] for row in cur.fetchall()]


@app.post("/items")
def create_item(q: str):
    return {"items": query_items(q)}
"""


def _kv(key: str, value: str | int) -> dict[str, Any]:
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": value}}
    return {"key": key, "value": {"stringValue": value}}


def _otlp_resource_spans(trace_id: str) -> dict[str, Any]:
    return {
        "resource": {"attributes": [_kv("service.name", "items-api")]},
        "scopeSpans": [
            {
                "scope": {"name": "test-tracer"},
                "spans": [
                    {
                        "traceId": trace_id,
                        "spanId": "1111111111111111",
                        "name": "POST /items",
                        "kind": 2,
                        "startTimeUnixNano": "1700000000000000000",
                        "endTimeUnixNano": "1700000000020000000",
                        "attributes": [
                            _kv("http.request.method", "POST"),
                            _kv("http.route", "/items"),
                            _kv("http.response.status_code", 200),
                        ],
                    },
                    {
                        "traceId": trace_id,
                        "spanId": "2222222222222222",
                        "parentSpanId": "1111111111111111",
                        "name": "query_items",
                        "kind": 1,
                        "startTimeUnixNano": "1700000000002000000",
                        "endTimeUnixNano": "1700000000015000000",
                        "attributes": [
                            _kv("code.filepath", "app.py"),
                            _kv("code.lineno", 10),
                            _kv("code.function", "query_items"),
                        ],
                    },
                    {
                        "traceId": trace_id,
                        "spanId": "3333333333333333",
                        "parentSpanId": "2222222222222222",
                        "name": "sqlite SELECT",
                        "kind": 3,
                        "startTimeUnixNano": "1700000000004000000",
                        "endTimeUnixNano": "1700000000012000000",
                        "attributes": [
                            _kv("db.system.name", "sqlite"),
                            _kv("db.statement", "SELECT name FROM items"),
                        ],
                    },
                ],
            }
        ],
    }


def _sarif_payload() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Opengrep",
                        "semanticVersion": "2.1.0",
                        "rules": [
                            {
                                "id": "arch-dataflow.python.sqlite",
                                "properties": {"package_key": "sqlite3"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "arch-dataflow.python.sqlite",
                        "message": {"text": "User input reaches sqlite3.Cursor.execute"},
                        "fingerprints": {"matchBasedId/v1": "fp-items-sqlite-1"},
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "app.py"},
                                                        "region": {
                                                            "startLine": 15,
                                                            "startColumn": 17,
                                                            "snippet": {"text": "q"},
                                                        },
                                                    }
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "app.py"},
                                                        "region": {
                                                            "startLine": 10,
                                                            "startColumn": 5,
                                                            "snippet": {
                                                                "text": (
                                                                    "cur.execute("
                                                                    'f"SELECT name FROM items '
                                                                    "WHERE name = '{q}'\")"
                                                                )
                                                            },
                                                        },
                                                    }
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _init_indexed_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(_APP_PY, encoding="utf-8")
    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc == EXIT_DELTA_DETECTED
    return repo, cache


def test_runtime_otlp_json_and_collector_jsonl_e2e(tmp_path: Path) -> None:
    repo, cache = _init_indexed_repo(tmp_path)

    otlp_json = tmp_path / "trace.otlp.json"
    otlp_json.write_text(
        json.dumps({"resourceSpans": [_otlp_resource_spans("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]}),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "trace",
                "ingest",
                str(repo),
                "--otlp-file",
                str(otlp_json),
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )

    overlay_json = repo / "docs" / "arch" / "runtime-overlay.v1.json"
    overlay_js = repo / "docs" / "arch" / "runtime-overlay.v1.js"
    assert overlay_json.is_file()
    assert overlay_js.is_file()
    assert overlay_js.read_text(encoding="utf-8").startswith("window.__ARCH_RUNTIME__ = ")

    payload = json.loads(overlay_json.read_text(encoding="utf-8"))
    assert payload["unmatched"]["span_count"] == 0
    assert "ep:POST:/items" in payload["node_metrics"]
    assert "sym:app.query_items" in payload["node_metrics"]
    assert "ds:sqlite" in payload["node_metrics"]
    assert any(
        key.startswith("ep:POST:/items->sym:app.query_items") for key in payload["edge_metrics"]
    )
    assert any(key.startswith("sym:app.query_items->ds:sqlite") for key in payload["edge_metrics"])

    # Also verify collector JSONL ingestion on the same indexed repo.
    collector_jsonl = tmp_path / "collector.jsonl"
    line1 = json.dumps(
        {"resourceSpans": [_otlp_resource_spans("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]}
    )
    line2 = json.dumps(
        {"resourceSpans": [_otlp_resource_spans("cccccccccccccccccccccccccccccccc")]}
    )
    collector_jsonl.write_text(f"{line1}\n{line2}\n", encoding="utf-8")
    assert (
        main(
            [
                "trace",
                "ingest",
                str(repo),
                "--collector-file",
                str(collector_jsonl),
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )
    payload_jsonl = json.loads(overlay_json.read_text(encoding="utf-8"))
    assert payload_jsonl["source"]["kind"] == "otlp-json"
    assert payload_jsonl["unmatched"]["span_count"] == 0
    assert payload_jsonl["node_metrics"]["ep:POST:/items"]["span_count"] == 2


def test_dataflow_sarif_ingest_and_cli_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, cache = _init_indexed_repo(tmp_path)
    sarif_path = tmp_path / "opengrep.sarif"
    sarif_path.write_text(json.dumps(_sarif_payload()), encoding="utf-8")

    # 1. Direct normalise_sarif -> IndexStore -> export_dataflow pipeline.
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    overview = json.loads((repo / "docs" / "arch" / "overview.json").read_text(encoding="utf-8"))
    with IndexStore(cache_paths.index_db) as store:
        rows = normalise_sarif(sarif_path, store, overview, repo_root=repo)
        assert len(rows) == 1
        assert rows[0]["entry_id"] == "ep:POST:/items"
        assert rows[0]["sink_boundary_id"] == "ds:sqlite"
        store.replace_dataflow_edges(rows)
        persisted = store.get_dataflow_edges()
        assert len(persisted) == 1

    json_path, js_path = export_dataflow(
        repo / "docs", persisted, tool="opengrep", tool_version="2.1.0"
    )
    assert json_path.is_file()
    assert js_path.is_file()
    assert js_path.read_text(encoding="utf-8").startswith("window.__ARCH_DATAFLOW__ = ")

    # 2. Full CLI runner path with mocked Opengrep subprocess.
    monkeypatch.setattr(
        runner,
        "resolve_dataflow_engine",
        lambda engine, cache_dir=None: (Path("/bin/true"), "2.1.0", {}),
    )
    monkeypatch.setattr(runner, "run_opengrep", lambda *args, **kwargs: sarif_path)
    monkeypatch.setattr(runner, "_stitch_python_dispatches", lambda *args, **kwargs: None)

    assert (
        main(
            [
                "dataflow",
                str(repo),
                "--engine",
                "opengrep",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )

    sidecar = json.loads((repo / "docs" / "arch" / "dataflow.v1.json").read_text(encoding="utf-8"))
    assert sidecar["schema_version"] == "1.0"
    assert sidecar["tool"] == "opengrep"
    assert sidecar["tool_version"] == "2.1.0"
    assert len(sidecar["edges"]) == 1
    edge = sidecar["edges"][0]
    assert edge["entry_id"] == "ep:POST:/items"
    assert edge["sink_boundary_id"] == "ds:sqlite"
    assert edge["kind"] == "dataflow"


def test_dataflow_runner_honors_scope_exclusions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "scoped_repo"
    repo.mkdir()
    (repo / "app.py").write_text(_APP_PY, encoding="utf-8")
    (repo / "e2e").mkdir()
    (repo / "e2e" / "smoke.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/e2e')\n"
        "def e2e():\n"
        "    return {}\n",
        encoding="utf-8",
    )
    (repo / "ignored").mkdir()
    (repo / "ignored" / "extra.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/ignored')\n"
        "def ign():\n"
        "    return {}\n",
        encoding="utf-8",
    )
    (repo / ".arch-indexer.toml").write_text(
        '[scope]\nexclude_globs = ["ignored/**"]\n',
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )

    captured_targets: list[str] = []
    sarif_path = tmp_path / "empty.sarif"
    sarif_path.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")

    def fake_run_opengrep(repo_root: Path, rules_dir: Path, targets: Any, **kwargs: Any) -> Path:
        captured_targets.extend(str(t) for t in (targets or ()))
        return sarif_path

    monkeypatch.setattr(
        runner,
        "resolve_dataflow_engine",
        lambda engine, cache_dir=None: (Path("/bin/true"), "2.1.0", {}),
    )
    monkeypatch.setattr(runner, "run_opengrep", fake_run_opengrep)
    monkeypatch.setattr(runner, "_stitch_python_dispatches", lambda *args, **kwargs: None)

    result = runner.run_dataflow(repo, engine="opengrep", cache_dir=cache)
    assert result["edge_count"] == 0
    assert captured_targets == ["app.py"]


def test_dataflow_dispatch_stitch_honors_scope_exclusions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "dispatch_scoped_repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import asyncio\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "def run_worker(q: str) -> str:\n"
        "    return q\n"
        "@app.post('/dispatch')\n"
        "async def dispatch_ep(q: str):\n"
        "    loop = asyncio.get_running_loop()\n"
        "    return await loop.run_in_executor(None, run_worker, q)\n",
        encoding="utf-8",
    )
    (repo / "ignored").mkdir()
    (repo / "ignored" / "extra.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "def run_worker(q: str) -> str:\n"
        "    return q\n"
        "@app.post('/ignored-dispatch')\n"
        "async def ignored_ep(q: str):\n"
        "    return q\n",
        encoding="utf-8",
    )
    (repo / "e2e").mkdir()
    (repo / "e2e" / "smoke.py").write_text(
        "def run_worker(q: str) -> str:\n" "    return q\n",
        encoding="utf-8",
    )
    (repo / ".arch-indexer.toml").write_text(
        '[scope]\nexclude_globs = ["ignored/**"]\n',
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )

    dispatch_sarif = tmp_path / "dispatch.sarif"
    dispatch_sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Opengrep", "semanticVersion": "2.1.0", "rules": []}},
                        "results": [
                            {
                                "ruleId": "arch-dataflow.internal.python-dispatch",
                                "codeFlows": [
                                    {
                                        "threadFlows": [
                                            {
                                                "locations": [
                                                    {
                                                        "location": {
                                                            "physicalLocation": {
                                                                "artifactLocation": {"uri": "app.py"},
                                                                "region": {
                                                                    "startLine": 7,
                                                                    "snippet": {"text": "q"},
                                                                },
                                                            }
                                                        }
                                                    },
                                                    {
                                                        "location": {
                                                            "physicalLocation": {
                                                                "artifactLocation": {"uri": "app.py"},
                                                                "region": {
                                                                    "startLine": 9,
                                                                    "snippet": {
                                                                        "text": "loop.run_in_executor(None, run_worker, q)"
                                                                    },
                                                                },
                                                            }
                                                        }
                                                    },
                                                ]
                                            }
                                        ]
                                    }
                                ],
                            },
                            {
                                "ruleId": "arch-dataflow.internal.python-dispatch",
                                "codeFlows": [
                                    {
                                        "threadFlows": [
                                            {
                                                "locations": [
                                                    {
                                                        "location": {
                                                            "physicalLocation": {
                                                                "artifactLocation": {
                                                                    "uri": "ignored/extra.py"
                                                                },
                                                                "region": {
                                                                    "startLine": 6,
                                                                    "snippet": {"text": "q"},
                                                                },
                                                            }
                                                        }
                                                    },
                                                    {
                                                        "location": {
                                                            "physicalLocation": {
                                                                "artifactLocation": {
                                                                    "uri": "ignored/extra.py"
                                                                },
                                                                "region": {
                                                                    "startLine": 7,
                                                                    "snippet": {
                                                                        "text": "loop.run_in_executor(None, run_worker, q)"
                                                                    },
                                                                },
                                                            }
                                                        }
                                                    },
                                                ]
                                            }
                                        ]
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    helper_sarif = tmp_path / "helper.sarif"
    helper_sarif.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")

    calls: list[list[str]] = []

    def fake_run_opengrep(repo_root: Path, rules_dir: Path, targets: Any, **kwargs: Any) -> Path:
        calls.append([str(t) for t in (targets or ())])
        if kwargs.get("out_path") is not None:
            out = Path(kwargs["out_path"])
            out.write_text(helper_sarif.read_text(encoding="utf-8"), encoding="utf-8")
            return out
        return dispatch_sarif

    monkeypatch.setattr(
        runner,
        "resolve_dataflow_engine",
        lambda engine, cache_dir=None: (Path("/bin/true"), "2.1.0", {}),
    )
    monkeypatch.setattr(runner, "run_opengrep", fake_run_opengrep)

    result = runner.run_dataflow(repo, engine="opengrep", cache_dir=cache)
    assert result["edge_count"] == 0
    assert calls == [["app.py"], ["app.py"]]

