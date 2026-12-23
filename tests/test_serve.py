# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for optional read-only `arch-indexer serve` (spec §6.3, §7.1)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_ERROR, build_parser, main
from arch_indexer.serve import DEFAULT_SERVE_HOST, DEFAULT_SERVE_PORT, create_server

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "otlp"


def _make_indexed_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "fastapi_rag_service.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.post('/ask')\n"
        "def ask():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )
    return repo, cache


def test_serve_cli_defaults_and_validation(tmp_path: Path) -> None:
    args = build_parser().parse_args(["serve", str(tmp_path)])
    assert args.host == DEFAULT_SERVE_HOST == "127.0.0.1"
    assert args.port == DEFAULT_SERVE_PORT == 8765
    assert args.from_runtime_db is False

    rt_args = build_parser().parse_args(
        ["serve", str(tmp_path), "--from-runtime-db", "--poll-interval", "0.5"]
    )
    assert rt_args.from_runtime_db is True
    assert rt_args.poll_interval == 0.5

    for bad_interval in ("0", "-1.5", "nan", "inf", "-inf", "abc"):
        try:
            build_parser().parse_args(["serve", str(tmp_path), "--poll-interval", bad_interval])
            raise AssertionError(f"Expected argparse failure for --poll-interval {bad_interval!r}")
        except SystemExit:
            pass

    assert main(["serve", str(tmp_path), "--jaeger", "http://127.0.0.1:16686"]) == EXIT_ERROR
    assert (
        main(
            [
                "serve",
                str(tmp_path),
                "--jaeger",
                "http://127.0.0.1:16686",
                "--service",
                "svc",
                "--from-runtime-db",
            ]
        )
        == EXIT_ERROR
    )


def test_serve_read_only_static_and_traversal_protection(tmp_path: Path) -> None:
    repo, cache = _make_indexed_repo(tmp_path)
    server, _state = create_server(repo, port=0, cache_dir=str(cache))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            assert "text/html" in resp.headers.get("Content-Type", "")
            body = resp.read().decode("utf-8")
            assert "flow-viewer" in body or "arch-overview-data" in body

        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/arch/overview.json", timeout=5
        ) as resp:
            assert resp.status == 200
            ov = json.loads(resp.read().decode("utf-8"))
            assert ov["schema_version"] == "2.0"

        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/arch/runtime-overlay.v1.js", timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("Cache-Control") == "no-store"
            assert resp.read().decode("utf-8") == "window.__ARCH_RUNTIME__ = null;\n"

        # POST is rejected (read-only)
        post_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/",
            data=b"{}",
            method="POST",
        )
        try:
            urllib.request.urlopen(post_req, timeout=5)
            raise AssertionError("Expected 405 for POST")
        except urllib.error.HTTPError as err:
            assert err.code == 405

        # Path traversal cannot escape docs_dir
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/../fastapi_rag_service.py", timeout=5)
            raise AssertionError("Expected 404 for traversal")
        except urllib.error.HTTPError as err:
            assert err.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_serve_live_jaeger_polling_serves_in_memory_without_mutating_docs(
    tmp_path: Path,
) -> None:
    repo, cache = _make_indexed_repo(tmp_path)
    payload = (FIXTURES_DIR / "rag_ask_route.json").read_bytes()

    class StubJaeger(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    jaeger_srv = ThreadingHTTPServer(("127.0.0.1", 0), StubJaeger)
    jaeger_port = jaeger_srv.server_address[1]
    j_thread = threading.Thread(target=jaeger_srv.serve_forever, daemon=True)
    j_thread.start()

    server = None
    s_thread = None
    try:
        server, _state = create_server(
            repo,
            port=0,
            jaeger_url=f"http://127.0.0.1:{jaeger_port}",
            service="rag-api",
            cache_dir=str(cache),
        )
        serve_port = server.server_address[1]
        s_thread = threading.Thread(target=server.serve_forever, daemon=True)
        s_thread.start()

        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("Cache-Control") == "no-store"
            overlay = json.loads(resp.read().decode("utf-8"))
            assert overlay["source"]["kind"] == "jaeger"
            assert "ep:POST:/ask" in overlay["node_metrics"]

        # Serving live Jaeger overlays must remain read-only on repo/docs/
        assert not (repo / "docs" / "arch" / "runtime-overlay.v1.json").exists()
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if s_thread is not None:
            s_thread.join(timeout=2)
        jaeger_srv.shutdown()
        jaeger_srv.server_close()
        j_thread.join(timeout=2)


def test_serve_live_jaeger_failure_returns_unavailable_not_stale_static(tmp_path: Path) -> None:
    repo, cache = _make_indexed_repo(tmp_path)
    arch_dir = repo / "docs" / "arch"
    (arch_dir / "runtime-overlay.v1.json").write_text(
        '{"node_metrics": {}, "edge_metrics": {}, "stale": true}\n', encoding="utf-8"
    )
    (arch_dir / "runtime-overlay.v1.js").write_text(
        'window.__ARCH_RUNTIME__ = {"stale": true};\n', encoding="utf-8"
    )

    class FailingJaeger(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    jaeger_srv = ThreadingHTTPServer(("127.0.0.1", 0), FailingJaeger)
    jaeger_port = jaeger_srv.server_address[1]
    j_thread = threading.Thread(target=jaeger_srv.serve_forever, daemon=True)
    j_thread.start()

    server = None
    s_thread = None
    try:
        server, _state = create_server(
            repo,
            port=0,
            jaeger_url=f"http://127.0.0.1:{jaeger_port}",
            service="rag-api",
            cache_dir=str(cache),
        )
        serve_port = server.server_address[1]
        s_thread = threading.Thread(target=server.serve_forever, daemon=True)
        s_thread.start()

        for overlay_path in ("arch/runtime-overlay.v1.json", "arch/runtime-overlay.v1.js"):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{serve_port}/{overlay_path}", timeout=5)
                raise AssertionError(f"Expected 503 for {overlay_path}")
            except urllib.error.HTTPError as err:
                assert err.code == 503
                assert err.headers.get("Cache-Control") == "no-store"
                assert err.read() == b"Live runtime overlay unavailable\n"
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if s_thread is not None:
            s_thread.join(timeout=2)
        jaeger_srv.shutdown()
        jaeger_srv.server_close()
        j_thread.join(timeout=2)


def test_serve_live_jaeger_stale_overlay_is_marked_after_refresh_failure(
    tmp_path: Path,
) -> None:
    repo, cache = _make_indexed_repo(tmp_path)
    payload = (FIXTURES_DIR / "rag_ask_route.json").read_bytes()
    mode = {"fail": False}

    class SwitchableJaeger(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if mode["fail"]:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    jaeger_srv = ThreadingHTTPServer(("127.0.0.1", 0), SwitchableJaeger)
    jaeger_port = jaeger_srv.server_address[1]
    j_thread = threading.Thread(target=jaeger_srv.serve_forever, daemon=True)
    j_thread.start()

    server = None
    s_thread = None
    try:
        server, state = create_server(
            repo,
            port=0,
            jaeger_url=f"http://127.0.0.1:{jaeger_port}",
            service="rag-api",
            cache_dir=str(cache),
        )
        serve_port = server.server_address[1]
        s_thread = threading.Thread(target=server.serve_forever, daemon=True)
        s_thread.start()

        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
        ) as resp:
            assert resp.headers.get("X-Arch-Overlay-Status") == "fresh"
            fresh_overlay = json.loads(resp.read().decode("utf-8"))

        mode["fail"] = True
        assert state.refresh_from_jaeger() is None

        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Arch-Overlay-Status") == "stale"
            assert json.loads(resp.read().decode("utf-8")) == fresh_overlay

        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.js", timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Arch-Overlay-Status") == "stale"
            assert resp.read().decode("utf-8").startswith("window.__ARCH_RUNTIME__ = {")
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if s_thread is not None:
            s_thread.join(timeout=2)
        jaeger_srv.shutdown()
        jaeger_srv.server_close()
        j_thread.join(timeout=2)


def test_serve_url_decoding_overlay_normalization_nul_byte_and_readonly_store(
    tmp_path: Path,
) -> None:
    import http.client

    from arch_indexer.config import RepoCachePaths
    from arch_indexer.store import IndexStore

    repo, cache = _make_indexed_repo(tmp_path)
    (repo / "docs" / "arch" / "my note.json").write_text('{"ok": true}\n', encoding="utf-8")
    # Write a stale static overlay file that live normalization must NOT serve.
    (repo / "docs" / "arch" / "runtime-overlay.v1.json").write_text(
        '{"stale_disk": true}\n', encoding="utf-8"
    )
    (repo / "docs" / "arch" / "runtime-overlay.v1.js").write_text(
        'window.__ARCH_RUNTIME__ = {"stale_disk": true};\n', encoding="utf-8"
    )

    payload = (FIXTURES_DIR / "rag_ask_route.json").read_bytes()

    class StubJaeger(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    jaeger_srv = ThreadingHTTPServer(("127.0.0.1", 0), StubJaeger)
    jaeger_port = jaeger_srv.server_address[1]
    j_thread = threading.Thread(target=jaeger_srv.serve_forever, daemon=True)
    j_thread.start()

    # Make SQLite index.db read-only to confirm live refresh opens it with mode=ro.
    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    db_path.chmod(0o444)
    with IndexStore(db_path, read_only=True) as ro_store:
        assert ro_store.get_summary()["total_files"] >= 1

    server = None
    s_thread = None
    try:
        server, _state = create_server(
            repo,
            port=0,
            jaeger_url=f"http://127.0.0.1:{jaeger_port}",
            service="rag-api",
            cache_dir=str(cache),
        )
        serve_port = server.server_address[1]
        s_thread = threading.Thread(target=server.serve_forever, daemon=True)
        s_thread.start()

        # Percent-encoded filename resolves cleanly.
        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/my%20note.json", timeout=5
        ) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8")) == {"ok": True}

        # Non-canonical paths to live overlays still hit live memory overlay, not stale disk.
        for path in (
            "/./arch/runtime-overlay.v1.json",
            "/arch//runtime-overlay.v1.json",
            "/arch/sub/../runtime%2Doverlay.v1.json",
        ):
            with urllib.request.urlopen(f"http://127.0.0.1:{serve_port}{path}", timeout=5) as resp:
                assert resp.status == 200
                assert resp.headers.get("Cache-Control") == "no-store"
                ov = json.loads(resp.read().decode("utf-8"))
                assert ov["source"]["kind"] == "jaeger"
                assert "stale_disk" not in ov

        # NUL byte returns 400 Bad Request, never 500.
        conn = http.client.HTTPConnection("127.0.0.1", serve_port, timeout=5)
        try:
            conn.request("GET", "/arch/%00bad.json")
            res = conn.getresponse()
            assert res.status == 400
        finally:
            conn.close()
    finally:
        db_path.chmod(0o644)
        if server is not None:
            server.shutdown()
            server.server_close()
        if s_thread is not None:
            s_thread.join(timeout=2)
        jaeger_srv.shutdown()
        jaeger_srv.server_close()
        j_thread.join(timeout=2)


def _post_otlp(port: int, body: bytes, content_type: str) -> None:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/traces",
        data=body,
        headers={"Content-Type": content_type},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200


def _build_ask_proto_bytes() -> bytes:
    from arch_indexer.runtime._otlp.opentelemetry.proto.collector.trace.v1 import (
        trace_service_pb2,
    )
    from arch_indexer.runtime._otlp.opentelemetry.proto.common.v1.common_pb2 import (
        AnyValue,
        KeyValue,
    )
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

    span = ProtoSpan(
        trace_id=bytes.fromhex("11" * 16),
        span_id=bytes.fromhex("22" * 8),
        name="POST /ask",
        kind=ProtoSpan.SPAN_KIND_SERVER,
        start_time_unix_nano=1700000001000000000,
        end_time_unix_nano=1700000001025000000,
        status=ProtoStatus(code=ProtoStatus.STATUS_CODE_OK),
        attributes=[
            KeyValue(key="http.request.method", value=AnyValue(string_value="POST")),
            KeyValue(key="http.route", value=AnyValue(string_value="/ask")),
        ],
    )
    req = trace_service_pb2.ExportTraceServiceRequest(
        resource_spans=[ResourceSpans(scope_spans=[ScopeSpans(spans=[span])])]
    )
    req.resource_spans[0].resource.attributes.append(
        KeyValue(key="service.name", value=AnyValue(string_value="rag-api"))
    )
    return req.SerializeToString()


def _start_otlp(repo: Path, cache: Path) -> tuple[Any, Any, threading.Thread, int]:
    from arch_indexer.runtime.collector import RuntimeSpanStore, create_otlp_server

    store = RuntimeSpanStore(repo, cache_dir=cache)
    srv = create_otlp_server(store, host="127.0.0.1", port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return store, srv, thread, srv.server_address[1]


def test_serve_live_runtime_db_json_and_protobuf_otlp(tmp_path: Path, monkeypatch: Any) -> None:
    import time

    repo, cache = _make_indexed_repo(tmp_path)
    otlp_store, otlp_srv, otlp_thread, otlp_port = _start_otlp(repo, cache)
    server, state = create_server(repo, port=0, cache_dir=str(cache), from_runtime_db=True)
    serve_port = server.server_address[1]
    s_thread = threading.Thread(target=server.serve_forever, daemon=True)
    s_thread.start()
    try:
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
            )
            raise AssertionError("Expected 503 before spans arrive")
        except urllib.error.HTTPError as err:
            assert err.code == 503

        otlp_json = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [{"key": "service.name", "value": {"stringValue": "rag-api"}}]
                    },
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "traceId": "aa" * 16,
                                    "spanId": "bb" * 8,
                                    "name": "POST /ask",
                                    "kind": 2,
                                    "startTimeUnixNano": "1700000000000000000",
                                    "endTimeUnixNano": "1700000000015000000",
                                    "attributes": [
                                        {
                                            "key": "http.request.method",
                                            "value": {"stringValue": "POST"},
                                        },
                                        {"key": "http.route", "value": {"stringValue": "/ask"}},
                                    ],
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        t0 = time.monotonic()
        _post_otlp(otlp_port, json.dumps(otlp_json).encode("utf-8"), "application/json")
        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Arch-Overlay-Status") == "fresh"
            assert time.monotonic() - t0 <= 1.5
            overlay = json.loads(resp.read().decode("utf-8"))
            assert overlay["source"]["kind"] == "runtime-db"
            assert overlay["join_stats"]["total_spans"] == 1
            assert "ep:POST:/ask" in overlay["node_metrics"]
            assert state._last_runtime_cursor == 1

        join_calls = 0
        orig_join = state._join_spans

        def _counting_join(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal join_calls
            join_calls += 1
            return orig_join(*args, **kwargs)

        monkeypatch.setattr(state, "_join_spans", _counting_join)
        assert state.refresh_from_runtime_db() is not None
        assert join_calls == 0

        t1 = time.monotonic()
        _post_otlp(otlp_port, _build_ask_proto_bytes(), "application/x-protobuf")
        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
        ) as resp:
            assert resp.status == 200
            assert time.monotonic() - t1 <= 1.5
            overlay2 = json.loads(resp.read().decode("utf-8"))
            assert overlay2["join_stats"]["total_spans"] == 2
            assert state._last_runtime_cursor == 2
            assert join_calls == 1
        assert not (repo / "docs" / "arch" / "runtime-overlay.v1.json").exists()

        otlp_store.conn.execute("DELETE FROM runtime_spans")
        otlp_store.conn.commit()
        for _ in range(2):
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
                )
                raise AssertionError("Expected 503 after runtime_spans cleared")
            except urllib.error.HTTPError as err:
                assert err.code == 503
        assert state.get_overlay_snapshot() == (None, None)
        assert state._last_runtime_cursor == 0
    finally:
        server.shutdown()
        server.server_close()
        s_thread.join(timeout=2)
        otlp_srv.shutdown()
        otlp_srv.server_close()
        otlp_thread.join(timeout=2)
        otlp_store.close()


def test_serve_auto_detects_runtime_db_without_flag(tmp_path: Path) -> None:
    repo, cache = _make_indexed_repo(tmp_path)
    otlp_store, otlp_srv, otlp_thread, otlp_port = _start_otlp(repo, cache)
    _post_otlp(otlp_port, _build_ask_proto_bytes(), "application/x-protobuf")
    server, _state = create_server(repo, port=0, cache_dir=str(cache))
    serve_port = server.server_address[1]
    s_thread = threading.Thread(target=server.serve_forever, daemon=True)
    s_thread.start()
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{serve_port}/arch/runtime-overlay.v1.json", timeout=5
        ) as resp:
            assert resp.status == 200
            overlay = json.loads(resp.read().decode("utf-8"))
            assert overlay["source"]["kind"] == "runtime-db"
            assert "ep:POST:/ask" in overlay["node_metrics"]
    finally:
        server.shutdown()
        server.server_close()
        s_thread.join(timeout=2)
        otlp_srv.shutdown()
        otlp_srv.server_close()
        otlp_thread.join(timeout=2)
        otlp_store.close()
