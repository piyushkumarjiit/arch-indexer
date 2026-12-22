# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for W3-7: passive local OTLP collector, secret masking, and read-only Runtime MCP tools."""

from __future__ import annotations

import gzip
import io
import json
import sqlite3
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from arch_indexer.cli import main as cli_main
from arch_indexer.mcp.handlers import McpToolError, ReadOnlyMcpHandlers
from arch_indexer.mcp.server import McpStdioServer
from arch_indexer.runtime._otlp.opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from arch_indexer.runtime._otlp.opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from arch_indexer.runtime._otlp.opentelemetry.proto.trace.v1.trace_pb2 import (
    ResourceSpans,
    ScopeSpans,
)
from arch_indexer.runtime._otlp.opentelemetry.proto.trace.v1.trace_pb2 import (
    Span as ProtoSpan,
)
from arch_indexer.runtime._otlp.opentelemetry.proto.trace.v1.trace_pb2 import (
    Status as ProtoStatus,
)
from arch_indexer.runtime.collector import (
    DEFAULT_OTLP_HOST,
    DEFAULT_OTLP_PORT,
    RuntimeSpanStore,
    create_otlp_server,
    ingest_ndjson_file,
    runtime_db_path,
)


def _otlp_json_payload(
    *,
    service_name: str = "billing-api",
    trace_id: str = "0123456789abcdef0123456789abcdef",
    span_id: str = "0123456789abcdef",
    name: str = "GET /checkout",
    url_path: str = "/checkout?token=" + "ghp_" + "1234567890abcdefghijklmnop",
    db_statement: str = "SELECT * FROM users WHERE password='raw_" + "password_123'",
    status_code: int = 1,
    include_exception: bool = False,
) -> dict:
    events = []
    if include_exception:
        events.append(
            {
                "name": "exception",
                "attributes": [
                    {"key": "exception.type", "value": {"stringValue": "ValueError"}},
                    {
                        "key": "exception.stacktrace",
                        "value": {
                            "stringValue": (
                                '  File "app/billing.py", line 42, in charge\n'
                                '    raise ValueError("bad")'
                            )
                        },
                    },
                ],
            }
        )
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": service_name}}]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": trace_id,
                                "spanId": span_id,
                                "parentSpanId": "",
                                "name": name,
                                "kind": 2,
                                "startTimeUnixNano": "1700000000000000000",
                                "endTimeUnixNano": "1700000000050000000",
                                "status": {"code": status_code},
                                "attributes": [
                                    {"key": "http.request.method", "value": {"stringValue": "GET"}},
                                    {"key": "http.route", "value": {"stringValue": "/checkout"}},
                                    {"key": "url.path", "value": {"stringValue": url_path}},
                                    {"key": "db.statement", "value": {"stringValue": db_statement}},
                                ],
                                "events": events,
                            }
                        ]
                    }
                ],
            }
        ]
    }


def _otlp_proto_bytes(
    *,
    service_name: str = "auth-svc",
    trace_id: bytes = bytes.fromhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    span_id: bytes = bytes.fromhex("bbbbbbbbbbbbbbbb"),
    name: str = "POST /login",
    server_addr: str = "https://admin:" + "hunter2@auth.internal:5432",
) -> bytes:
    req = ExportTraceServiceRequest(
        resource_spans=[
            ResourceSpans(
                scope_spans=[
                    ScopeSpans(
                        spans=[
                            ProtoSpan(
                                trace_id=trace_id,
                                span_id=span_id,
                                name=name,
                                kind=ProtoSpan.SPAN_KIND_SERVER,
                                start_time_unix_nano=1700000001000000000,
                                end_time_unix_nano=1700000001020000000,
                                status=ProtoStatus(code=ProtoStatus.STATUS_CODE_OK),
                                attributes=[
                                    KeyValue(
                                        key="server.address",
                                        value=AnyValue(string_value=server_addr),
                                    ),
                                    KeyValue(
                                        key="http.request.header.authorization",
                                        value=AnyValue(string_value="Bearer " + "secret_jwt"),
                                    ),
                                ],
                            )
                        ]
                    )
                ]
            )
        ]
    )
    req.resource_spans[0].resource.attributes.append(
        KeyValue(key="service.name", value=AnyValue(string_value=service_name))
    )
    return req.SerializeToString()


def test_loopback_default_bind() -> None:
    assert DEFAULT_OTLP_HOST == "127.0.0.1"
    assert DEFAULT_OTLP_PORT == 4318


def test_otlp_http_json_and_proto_receive_mask_and_query_mcp(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()

    store = RuntimeSpanStore(repo, cache_dir=cache_dir)
    server = create_otlp_server(store, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. Send OTLP/HTTP JSON (with secret in url.path and disallowed db.statement)
        json_body = json.dumps(
            _otlp_json_payload(
                status_code=2,
                include_exception=True,
            )
        ).encode("utf-8")
        req_json = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/traces",
            data=json_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_json, timeout=5) as resp:
            assert resp.status == 200
            assert "partialSuccess" in resp.read().decode("utf-8")

        # 2. Send OTLP/HTTP protobuf (gzipped, with secret URL credentials in server.address)
        proto_body = gzip.compress(_otlp_proto_bytes())
        req_proto = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/traces",
            data=proto_body,
            headers={
                "Content-Type": "application/x-protobuf",
                "Content-Encoding": "gzip",
            },
            method="POST",
        )
        with urllib.request.urlopen(req_proto, timeout=5) as resp:
            assert resp.status == 200

        # 3. Unknown path returns 404
        req_404 = urllib.request.Request(
            f"http://127.0.0.1:{port}/unknown",
            data=b"{}",
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_404, timeout=5)
        assert exc_info.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        store.close()

    # Verify index.db was never created/mutated
    assert list(cache_dir.rglob("index.db")) == []

    # Query via MCP handlers & stdio server
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        tool_names = {s["name"] for s in handlers.tool_schemas()}
        assert {"runtime_spans", "runtime_summary"} <= tool_names

        spans_res = handlers.dispatch("runtime_spans", {"service": "billing-api"})
        assert spans_res["available"] is True
        assert spans_res["total"] == 1
        span = spans_res["spans"][0]
        assert span["status"] == "ERROR"
        assert "ghp_" not in json.dumps(span)
        assert "[REDACTED]" in span["attrs"]["url.path"]
        assert "db.statement" not in span["attrs"]
        assert span["exceptions"][0]["type"] == "ValueError"

        proto_res = handlers.dispatch("runtime_spans", {"service": "auth-svc"})
        assert proto_res["total"] == 1
        pspan = proto_res["spans"][0]
        assert "hunter2" not in json.dumps(pspan)
        assert "[REDACTED]" in pspan["attrs"]["server.address"]
        assert "http.request.header.authorization" not in pspan["attrs"]

        summary = handlers.dispatch("runtime_summary", {})
        assert summary["available"] is True
        assert summary["span_count"] == 2
        assert summary["trace_count"] == 2
        assert summary["error_count"] == 1
        assert len(summary["recent_exceptions"]) == 1

        # Verify stdio MCP server exposes and executes runtime tools
        mcp = McpStdioServer(handlers)
        stdin = io.StringIO(
            "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "runtime_summary", "arguments": {}},
                        }
                    ),
                ]
            )
            + "\n"
        )
        stdout = io.StringIO()
        assert mcp.serve(stdin, stdout) == 0
        lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        assert {"runtime_spans", "runtime_summary"} <= {
            t["name"] for t in lines[0]["result"]["tools"]
        }
        call_payload = json.loads(lines[1]["result"]["content"][0]["text"])
        assert call_payload["span_count"] == 2
    finally:
        handlers.close()


def test_ndjson_file_input_and_cli_once(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    ndjson_file = tmp_path / "traces.ndjson"

    line1 = json.dumps(
        _otlp_json_payload(
            service_name="orders-svc",
            trace_id="11111111111111111111111111111111",
            span_id="1111111111111111",
            url_path="/orders?key=" + "AKIA" + "IOSFODNN7EXAMPLE",
        )
    )
    line2 = json.dumps(
        {
            "trace_id": "22222222222222222222222222222222",
            "span_id": "2222222222222222",
            "parent_id": "",
            "name": "worker.process",
            "kind": "INTERNAL",
            "start_ns": 1700000002000000000,
            "end_ns": 1700000002010000000,
            "status": "OK",
            "service_name": "worker-svc",
            "attrs": {
                "code.function.name": "process_job",
                "db.statement": "DROP TABLE secrets",
                "server.address": "https://svc:" + "topsecret99@db.local",
            },
            "exceptions": [],
        }
    )
    ndjson_file.write_text(f"{line1}\n{line2}\n", encoding="utf-8")

    rc = cli_main(
        [
            "debug",
            "listen",
            str(repo),
            "--ndjson",
            str(ndjson_file),
            "--once",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0

    db_file = runtime_db_path(repo, cache_dir)
    assert db_file.is_file()
    assert list(cache_dir.rglob("index.db")) == []

    # Read-only RuntimeSpanStore cannot mutate
    ro_store = RuntimeSpanStore(repo, cache_dir=cache_dir, read_only=True)
    try:
        with pytest.raises(sqlite3.OperationalError):
            ro_store.conn.execute("DELETE FROM runtime_spans")
    finally:
        ro_store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("runtime_spans", {"limit": 10})
        assert res["total"] == 2
        dumped = json.dumps(res)
        assert ("AKIA" + "IOSFODNN7EXAMPLE") not in dumped
        assert "topsecret99" not in dumped
        assert "DROP TABLE secrets" not in dumped
        assert "[REDACTED]" in dumped
    finally:
        handlers.close()


def test_runtime_mcp_tools_when_empty_and_validation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        spans_res = handlers.dispatch("runtime_spans", {})
        assert spans_res == {"available": False, "total": 0, "returned": 0, "spans": []}
        summary_res = handlers.dispatch("runtime_summary", {})
        assert summary_res["available"] is False
        assert summary_res["span_count"] == 0
        # Calling tools must not create runtime.db
        assert not runtime_db_path(repo, cache_dir).exists()

        with pytest.raises(McpToolError):
            handlers.dispatch("runtime_spans", {"status": "INVALID"})
        with pytest.raises(McpToolError):
            handlers.dispatch("runtime_spans", {"limit": 9999})
    finally:
        handlers.close()


def test_ingest_ndjson_file_direct(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    ndjson_file = tmp_path / "empty.ndjson"
    ndjson_file.write_text("\n", encoding="utf-8")

    store = RuntimeSpanStore(repo, cache_dir=cache_dir)
    try:
        assert ingest_ndjson_file(ndjson_file, store) == 0
    finally:
        store.close()


def test_otlp_http_error_edges_and_corrupt_runtime_db(tmp_path: Path) -> None:
    import http.client

    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()

    store = RuntimeSpanStore(repo, cache_dir=cache_dir)
    server = create_otlp_server(store, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(
                "POST",
                "/v1/traces",
                body=b"0\r\n\r\n",
                headers={"Transfer-Encoding": "chunked"},
            )
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 501

            conn.putrequest("POST", "/v1/traces", skip_accept_encoding=True)
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 411

            # Truncated gzip returns 400 instead of crashing handler thread
            truncated_gz = gzip.compress(b"{}")[:10]
            conn.request(
                "POST",
                "/v1/traces",
                body=truncated_gz,
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                    "Content-Length": str(len(truncated_gz)),
                },
            )
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 400

            # Gzip payload whose decompressed size exceeds MAX_OTLP_BODY_BYTES returns 413
            from arch_indexer.runtime.collector import MAX_OTLP_BODY_BYTES

            gz_bomb = gzip.compress(b" " * (MAX_OTLP_BODY_BYTES + 1024))
            conn.request(
                "POST",
                "/v1/traces",
                body=gz_bomb,
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                    "Content-Length": str(len(gz_bomb)),
                },
            )
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 413

            for unsupported_encoding in ("deflate", "br", "zstd"):
                conn.request(
                    "POST",
                    "/v1/traces",
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "Content-Encoding": unsupported_encoding,
                        "Content-Length": "2",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                assert resp.status == 415

            conn.request(
                "POST",
                "/v1/traces",
                body=json.dumps(_otlp_json_payload(name="identity_span")).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "identity",
                },
            )
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 200
        finally:
            conn.close()
    finally:
        server.shutdown()
        server.server_close()
        store.close()

    # Corrupted runtime.db surfaces McpToolError from runtime_spans & runtime_summary
    db_file = runtime_db_path(repo, cache_dir)
    db_file.write_bytes(b"not a sqlite database")
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        with pytest.raises(McpToolError):
            handlers.dispatch("runtime_spans", {})
        with pytest.raises(McpToolError):
            handlers.dispatch("runtime_summary", {})
    finally:
        handlers.close()


def test_query_spans_escapes_like_wildcards(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()

    store = RuntimeSpanStore(repo, cache_dir=cache_dir)
    try:
        store.insert_spans(
            [
                {
                    "trace_id": "1" * 32,
                    "span_id": "1" * 16,
                    "parent_id": "",
                    "name": "user_create",
                    "kind": "INTERNAL",
                    "start_ns": 100,
                    "end_ns": 200,
                    "status": "OK",
                    "service_name": "svc",
                    "attrs": {},
                    "exceptions": [],
                },
                {
                    "trace_id": "2" * 32,
                    "span_id": "2" * 16,
                    "parent_id": "",
                    "name": "userXcreate",
                    "kind": "INTERNAL",
                    "start_ns": 101,
                    "end_ns": 201,
                    "status": "OK",
                    "service_name": "svc",
                    "attrs": {},
                    "exceptions": [],
                },
                {
                    "trace_id": "3" * 32,
                    "span_id": "3" * 16,
                    "parent_id": "",
                    "name": "discount_100%",
                    "kind": "INTERNAL",
                    "start_ns": 102,
                    "end_ns": 202,
                    "status": "OK",
                    "service_name": "svc",
                    "attrs": {},
                    "exceptions": [],
                },
                {
                    "trace_id": "4" * 32,
                    "span_id": "4" * 16,
                    "parent_id": "",
                    "name": "path\\to\\span",
                    "kind": "INTERNAL",
                    "start_ns": 103,
                    "end_ns": 203,
                    "status": "OK",
                    "service_name": "svc",
                    "attrs": {},
                    "exceptions": [],
                },
            ]
        )

        total, spans = store.query_spans(name="user_create")
        assert total == 1
        assert [s["name"] for s in spans] == ["user_create"]

        total, spans = store.query_spans(name="100%")
        assert total == 1
        assert [s["name"] for s in spans] == ["discount_100%"]

        total, spans = store.query_spans(name="path\\to")
        assert total == 1
        assert [s["name"] for s in spans] == ["path\\to\\span"]
    finally:
        store.close()


def test_runtime_db_retention_max_spans(tmp_path: Path) -> None:
    from arch_indexer.runtime.collector import DEFAULT_MAX_SPANS

    assert DEFAULT_MAX_SPANS == 50_000
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    cache_dir.mkdir()

    with pytest.raises(ValueError, match="max_spans"):
        RuntimeSpanStore(repo, cache_dir=cache_dir, max_spans=0)

    with RuntimeSpanStore(repo, cache_dir=cache_dir, max_spans=4) as store:
        batch = [
            {
                "trace_id": f"{i:032x}",
                "span_id": f"{i:016x}",
                "parent_id": "",
                "name": f"span-{i}",
                "kind": "INTERNAL",
                "start_ns": 1000 + i,
                "end_ns": 2000 + i,
                "status": "OK",
                "service_name": "svc",
                "attrs": {"url.path": "/item?token=" + "ghp_" + f"{i:020d}"},
                "exceptions": [],
            }
            for i in range(1, 7)
        ]
        assert store.insert_spans(batch) == 6
        total, kept = store.query_spans(limit=20)
        assert total == 4
        assert [s["name"] for s in kept] == ["span-6", "span-5", "span-4", "span-3"]
        assert "ghp_" not in json.dumps(kept)

    ndjson_file = tmp_path / "extra.ndjson"
    ndjson_file.write_text(
        json.dumps(
            _otlp_json_payload(trace_id="0" * 31 + "7", span_id="0" * 15 + "7", name="span-7")
        )
        + "\n",
        encoding="utf-8",
    )
    rc = cli_main(
        [
            "debug",
            "listen",
            str(repo),
            "--ndjson",
            str(ndjson_file),
            "--once",
            "--max-spans",
            "3",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    with RuntimeSpanStore(repo, cache_dir=cache_dir, read_only=True) as ro_store:
        total, kept = ro_store.query_spans(limit=20)
        assert total == 3
        assert [s["name"] for s in kept] == ["span-7", "span-6", "span-5"]
        assert "ghp_" not in json.dumps(kept)


def test_trace_ingest_from_runtime_db_end_to_end(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    cache_dir.mkdir()
    (repo / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.get('/checkout')\ndef checkout():\n    return {'ok': True}\n",
        encoding="utf-8",
    )
    assert cli_main(
        ["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache_dir)]
    ) in (0, 2)
    assert (
        cli_main(["trace", "ingest", str(repo), "--from-runtime-db", "--cache-dir", str(cache_dir)])
        == 1
    )

    ndjson_file = tmp_path / "traces.ndjson"
    ndjson_file.write_text(
        json.dumps(_otlp_json_payload(service_name="billing-api", name="GET /checkout")) + "\n",
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "debug",
                "listen",
                str(repo),
                "--ndjson",
                str(ndjson_file),
                "--once",
                "--cache-dir",
                str(cache_dir),
            ]
        )
        == 0
    )
    assert (
        cli_main(["trace", "ingest", str(repo), "--from-runtime-db", "--cache-dir", str(cache_dir)])
        == 0
    )

    overlay_json = repo / "docs" / "arch" / "runtime-overlay.v1.json"
    assert overlay_json.is_file() and (repo / "docs" / "arch" / "runtime-overlay.v1.js").is_file()
    raw_overlay = overlay_json.read_text(encoding="utf-8")
    assert "ghp_" not in raw_overlay and "raw_password_123" not in raw_overlay
    overlay = json.loads(raw_overlay)
    assert overlay["source"]["kind"] == "runtime-db"
    assert "ep:GET:/checkout" in overlay["node_metrics"]
    assert overlay["join_stats"]["exact_matched_spans"] == 1
    assert overlay["join_stats"]["service_matched_spans"] == 0
    assert overlay["join_stats"]["exact_match_rate"] == 1.0


def test_exact_join_excludes_service_tier(tmp_path: Path) -> None:
    from arch_indexer.runtime.join import EXACT_MATCH_TIERS, join, load_bundle_for_join

    assert set(EXACT_MATCH_TIERS) == {"code", "route", "peer"}
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    cache_dir.mkdir()
    (repo / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.get('/checkout')\ndef checkout():\n    return {'ok': True}\n",
        encoding="utf-8",
    )
    assert cli_main(
        ["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache_dir)]
    ) in (0, 2)

    overview, chunks = load_bundle_for_join(repo / "docs")
    svc_name = str(overview["parts"][0]["name"])
    service_only_span = {
        "trace_id": "a" * 32,
        "span_id": "b" * 16,
        "parent_id": "",
        "name": "internal.bg_tick",
        "kind": "INTERNAL",
        "start_ns": 1700000000000000000,
        "end_ns": 1700000000010000000,
        "status": "OK",
        "service_name": svc_name,
        "attrs": {},
        "exceptions": [],
    }
    route_span = {
        "trace_id": "c" * 32,
        "span_id": "d" * 16,
        "parent_id": "",
        "name": "GET /checkout",
        "kind": "SERVER",
        "start_ns": 1700000001000000000,
        "end_ns": 1700000001010000000,
        "status": "OK",
        "service_name": svc_name,
        "attrs": {"http.request.method": "GET", "http.route": "/checkout"},
        "exceptions": [],
    }

    overlay = join([service_only_span, route_span], overview, chunks)
    stats = overlay["join_stats"]
    assert stats["total_spans"] == 2
    assert stats["matched_spans"] == 2
    assert stats["exact_matched_spans"] == 1
    assert stats["service_matched_spans"] == 1
    assert stats["unmatched_spans"] == 0
    assert stats["exact_match_rate"] == 0.5
    assert stats["tiers"] == {"code": 0, "route": 1, "peer": 0, "service": 1, "unmatched": 0}

    with RuntimeSpanStore(repo, cache_dir=cache_dir) as store:
        store.insert_spans([service_only_span])
    assert (
        cli_main(["trace", "ingest", str(repo), "--from-runtime-db", "--cache-dir", str(cache_dir)])
        == 3
    )


def test_cli_corrupt_or_incomplete_runtime_db_returns_exit_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    cache_dir.mkdir()
    db_path = runtime_db_path(repo, cache_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # 1. Corrupt non-SQLite file in runtime.db
    db_path.write_bytes(b"not a valid sqlite database")
    assert (
        cli_main(["trace", "ingest", str(repo), "--from-runtime-db", "--cache-dir", str(cache_dir)])
        == 1
    )
    assert "Error ingesting traces:" in capsys.readouterr().err

    ndjson_file = tmp_path / "traces.ndjson"
    ndjson_file.write_text(json.dumps(_otlp_json_payload()) + "\n", encoding="utf-8")
    assert (
        cli_main(
            [
                "debug",
                "listen",
                str(repo),
                "--ndjson",
                str(ndjson_file),
                "--once",
                "--cache-dir",
                str(cache_dir),
            ]
        )
        == 1
    )
    assert "Error in debug listen:" in capsys.readouterr().err

    # 2. Valid SQLite file missing the runtime_spans table
    db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE other (id INTEGER)")
        conn.commit()
    finally:
        conn.close()
    assert (
        cli_main(["trace", "ingest", str(repo), "--from-runtime-db", "--cache-dir", str(cache_dir)])
        == 1
    )
    assert "Error ingesting traces:" in capsys.readouterr().err

