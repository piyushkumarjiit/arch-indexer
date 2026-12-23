# SPDX-License-Identifier: FSL-1.1-ALv2
"""Passive local OTLP/HTTP collector, NDJSON ingestion, and secret-masked runtime span store."""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
import sqlite3
import sys
import threading
import time
import zlib
from collections.abc import Mapping, Sequence
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.masking import mask_secrets
from arch_indexer.runtime._otlp.opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceResponse,
)
from arch_indexer.runtime.otlp import (
    ALLOWED_ATTR_KEYS,
    Span,
    SpanException,
    parse_otlp_json_text,
    parse_otlp_payload,
    parse_otlp_proto_bytes,
)

DEFAULT_OTLP_HOST = "127.0.0.1"
DEFAULT_OTLP_PORT = 4318
DEFAULT_MAX_SPANS = 50_000
RUNTIME_DB_NAME = "runtime.db"
MAX_OTLP_BODY_BYTES = 16 * 1024 * 1024


def _strip_host_port(raw: str) -> str | None:
    """Return normalized hostname from a Host header or bind address, or None if invalid."""
    value = raw.strip().lower()
    if not value or "@" in value or any(ch.isspace() for ch in value):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        host = value[1:end]
        rest = value[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return None
        return host or None
    if value.count(":") == 1:
        host, port = value.split(":", 1)
        if not port.isdigit():
            return None
        return host or None
    if ":" in value:
        return value
    return value


def is_loopback_host(host: str) -> bool:
    """Return True when ``host`` refers to a local loopback address."""
    norm = _strip_host_port(host)
    if norm is None:
        return False
    if norm == "localhost":
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def is_allowed_host_header(host_header: str | None, *, bound_host: str) -> bool:
    """Validate an HTTP ``Host`` header against DNS-rebinding attacks."""
    if not host_header:
        return False
    norm = _strip_host_port(host_header)
    if norm is None:
        return False
    if is_loopback_host(norm):
        return True
    bound_norm = _strip_host_port(bound_host)
    if bound_norm is None or is_loopback_host(bound_norm):
        return False
    if bound_norm in ("0.0.0.0", "::"):
        try:
            ipaddress.ip_address(norm)
            return True
        except ValueError:
            return False
    return norm == bound_norm


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runtime_spans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL, span_id TEXT NOT NULL, parent_id TEXT NOT NULL,
    name TEXT NOT NULL, kind TEXT NOT NULL, start_ns INTEGER NOT NULL,
    end_ns INTEGER NOT NULL, status TEXT NOT NULL, service_name TEXT NOT NULL,
    attrs_json TEXT NOT NULL, exceptions_json TEXT NOT NULL, recorded_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runtime_spans_trace ON runtime_spans(trace_id);
CREATE INDEX IF NOT EXISTS idx_runtime_spans_service ON runtime_spans(service_name);
"""


def runtime_db_path(repo_path: str | Path, cache_dir: str | Path | None = None) -> Path:
    """Return the local ``runtime.db`` path for ``repo_path`` without creating it."""
    return (
        RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir).repo_cache_dir
        / RUNTIME_DB_NAME
    )


def _mask_value(val: Any) -> Any:
    if isinstance(val, str):
        return mask_secrets(val)
    if isinstance(val, list):
        return [_mask_value(item) for item in val]
    if isinstance(val, Mapping):
        return {str(k): _mask_value(v) for k, v in val.items()}
    return val


def mask_span(span: Mapping[str, Any]) -> Span:
    """Filter attributes to ``ALLOWED_ATTR_KEYS`` and mask all secret literals."""
    raw_attrs = span.get("attrs") if isinstance(span.get("attrs"), Mapping) else {}
    masked_attrs = {
        str(k): _mask_value(v)
        for k, v in raw_attrs.items()
        if k in ALLOWED_ATTR_KEYS and v is not None
    }
    masked_excs: list[SpanException] = []
    for exc in span.get("exceptions") or ():
        if not isinstance(exc, Mapping):
            continue
        frames = [
            {"file": mask_secrets(str(f.get("file") or "")), "line": int(f.get("line") or 0)}
            for f in (exc.get("frames") or ())
            if isinstance(f, Mapping)
        ]
        masked_excs.append({"type": mask_secrets(str(exc.get("type") or "")), "frames": frames})
    return {
        "trace_id": str(span.get("trace_id") or ""),
        "span_id": str(span.get("span_id") or ""),
        "parent_id": str(span.get("parent_id") or ""),
        "name": mask_secrets(str(span.get("name") or "")),
        "kind": str(span.get("kind") or "UNSPECIFIED"),
        "start_ns": int(span.get("start_ns") or 0),
        "end_ns": int(span.get("end_ns") or 0),
        "status": str(span.get("status") or "UNSET"),
        "service_name": mask_secrets(str(span.get("service_name") or "")),
        "attrs": masked_attrs,
        "exceptions": masked_excs,
    }


class RuntimeSpanStore:
    """Thread-safe local SQLite store for secret-masked OTLP runtime spans."""

    def __init__(
        self,
        repo_path: str | Path,
        *,
        cache_dir: str | Path | None = None,
        read_only: bool = False,
        max_spans: int = DEFAULT_MAX_SPANS,
    ) -> None:
        if max_spans < 1:
            raise ValueError("max_spans must be >= 1")
        self.db_path = runtime_db_path(repo_path, cache_dir)
        self.read_only = read_only
        self.max_spans = max_spans
        self._lock = threading.Lock()
        if read_only:
            if not self.db_path.is_file():
                raise FileNotFoundError(f"Runtime store not found: {self.db_path}")
            uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            self.conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(_SCHEMA_SQL)
            self.conn.commit()
        self.conn.row_factory = sqlite3.Row

    def __enter__(self) -> RuntimeSpanStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def insert_spans(self, spans: Sequence[Mapping[str, Any]]) -> int:
        """Mask and persist spans locally; returns number of spans stored."""
        if not spans:
            return 0
        now_ns = time.time_ns()
        rows = []
        for raw in spans:
            sp = mask_span(raw)
            rows.append(
                (
                    sp["trace_id"],
                    sp["span_id"],
                    sp["parent_id"],
                    sp["name"],
                    sp["kind"],
                    sp["start_ns"],
                    sp["end_ns"],
                    sp["status"],
                    sp["service_name"],
                    json.dumps(sp["attrs"], ensure_ascii=False),
                    json.dumps(sp["exceptions"], ensure_ascii=False),
                    now_ns,
                )
            )
        with self._lock:
            self.conn.executemany(
                "INSERT INTO runtime_spans (trace_id, span_id, parent_id, name, kind, "
                "start_ns, end_ns, status, service_name, attrs_json, exceptions_json, "
                "recorded_at_ns) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            self.conn.execute(
                "DELETE FROM runtime_spans WHERE id <= ("
                "SELECT id FROM runtime_spans ORDER BY id DESC LIMIT 1 OFFSET ?"
                ")",
                (self.max_spans,),
            )
            self.conn.commit()
        return len(rows)

    def query_spans(
        self,
        *,
        trace_id: str | None = None,
        service: str | None = None,
        name: str | None = None,
        status: str | None = None,
        has_exception: bool | None = None,
        limit: int | None = 50,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Return ``(total_matching, spans)`` ordered newest-first."""
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (
            ("trace_id", trace_id),
            ("service_name", service),
            ("status", status),
        ):
            if val:
                clauses.append(f"{col} = ?")
                params.append(val)
        if name:
            escaped_name = name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("name LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped_name}%")
        if has_exception is not None:
            clauses.append("exceptions_json != '[]'" if has_exception else "exceptions_json = '[]'")

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = int(
                self.conn.execute(f"SELECT COUNT(*) FROM runtime_spans {where}", params).fetchone()[
                    0
                ]
            )
            limit_sql = " LIMIT ?" if limit is not None else ""
            exec_params = [*params, limit] if limit is not None else params
            rows = self.conn.execute(
                "SELECT trace_id, span_id, parent_id, name, kind, start_ns, end_ns, status, "
                f"service_name, attrs_json, exceptions_json FROM runtime_spans {where} "
                f"ORDER BY start_ns DESC, id DESC{limit_sql}",
                exec_params,
            ).fetchall()
        items = [
            {
                "trace_id": r["trace_id"],
                "span_id": r["span_id"],
                "parent_id": r["parent_id"],
                "name": r["name"],
                "kind": r["kind"],
                "start_ns": int(r["start_ns"]),
                "end_ns": int(r["end_ns"]),
                "status": r["status"],
                "service_name": r["service_name"],
                "attrs": json.loads(r["attrs_json"]),
                "exceptions": json.loads(r["exceptions_json"]),
            }
            for r in rows
        ]
        return total, items

    def load_spans(
        self,
        *,
        service: str | None = None,
        limit: int | None = None,
    ) -> list[Span]:
        """Return secret-masked spans (up to ``limit`` when set) for offline/CLI join."""
        _total, spans = self.query_spans(service=service, limit=limit)
        return spans  # type: ignore[return-value]

    def summarize(self, *, service: str | None = None, limit: int = 20) -> dict[str, Any]:
        """Return aggregate counts, per-service breakdown, top spans, and recent exceptions."""
        where = "WHERE service_name = ?" if service else ""
        params: list[Any] = [service] if service else []
        with self._lock:
            agg = self.conn.execute(
                f"SELECT COUNT(*), COUNT(DISTINCT trace_id), "
                f"SUM(CASE WHEN status = 'ERROR' THEN 1 ELSE 0 END) FROM runtime_spans {where}",
                params,
            ).fetchone()
            svc_rows = self.conn.execute(
                f"SELECT service_name, COUNT(*) AS cnt, "
                f"SUM(CASE WHEN status = 'ERROR' THEN 1 ELSE 0 END) AS err_cnt "
                f"FROM runtime_spans {where} GROUP BY service_name ORDER BY cnt DESC, service_name",
                params,
            ).fetchall()
            top_rows = self.conn.execute(
                f"SELECT name, COUNT(*) AS cnt FROM runtime_spans {where} "
                "GROUP BY name ORDER BY cnt DESC, name LIMIT ?",
                [*params, limit],
            ).fetchall()
            exc_where = (
                f"{where} AND exceptions_json != '[]'" if where else "WHERE exceptions_json != '[]'"
            )
            exc_rows = self.conn.execute(
                "SELECT trace_id, span_id, service_name, name, exceptions_json "
                f"FROM runtime_spans {exc_where} ORDER BY start_ns DESC, id DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        return {
            "available": True,
            "span_count": int(agg[0] or 0),
            "trace_count": int(agg[1] or 0),
            "error_count": int(agg[2] or 0),
            "services": [
                {
                    "service": r["service_name"],
                    "span_count": int(r["cnt"]),
                    "error_count": int(r["err_cnt"] or 0),
                }
                for r in svc_rows
            ],
            "top_spans": [{"name": r["name"], "count": int(r["cnt"])} for r in top_rows],
            "recent_exceptions": [
                {
                    "trace_id": r["trace_id"],
                    "span_id": r["span_id"],
                    "service": r["service_name"],
                    "span_name": r["name"],
                    "exceptions": json.loads(r["exceptions_json"]),
                }
                for r in exc_rows
            ],
        }


def parse_ndjson_spans(text: str) -> list[Span]:
    """Parse OTLP JSON/JSONL or flat span NDJSON lines into normalized ``Span`` dicts."""
    spans: list[Span] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid NDJSON on line {lineno}: {exc}") from exc
        if not isinstance(obj, Mapping):
            raise ValueError(f"Invalid NDJSON object on line {lineno}")
        if "resourceSpans" in obj or "resource_spans" in obj or "result" in obj:
            spans.extend(parse_otlp_payload(obj))
        else:
            spans.append(mask_span(obj))
    return spans


def ingest_ndjson_file(path: str | Path, store: RuntimeSpanStore) -> int:
    """Load an NDJSON trace file, mask secrets, and store spans in ``store``."""
    return store.insert_spans(parse_ndjson_spans(Path(path).read_text(encoding="utf-8")))


def create_otlp_server(
    store: RuntimeSpanStore,
    *,
    host: str = DEFAULT_OTLP_HOST,
    port: int = DEFAULT_OTLP_PORT,
) -> ThreadingHTTPServer:
    """Create a passive local OTLP/HTTP collector (JSON + protobuf on ``POST /v1/traces``)."""

    class OtlpCollectorHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_host(self) -> bool:
            if is_allowed_host_header(self.headers.get("Host"), bound_host=host):
                return True
            self._send(HTTPStatus.FORBIDDEN, "application/json", b'{"error":"forbidden host"}')
            return False

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            if self.path.split("?", 1)[0] == "/health":
                self._send(HTTPStatus.OK, "application/json", b'{"status":"ok"}')
                return
            self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            if self.path.split("?", 1)[0] != "/v1/traces":
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            transfer_encoding = self.headers.get("Transfer-Encoding", "").strip().lower()
            if transfer_encoding and transfer_encoding != "identity":
                self._send(
                    HTTPStatus.NOT_IMPLEMENTED,
                    "application/json",
                    b'{"error":"transfer-encoding not supported"}',
                )
                return
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                self._send(
                    HTTPStatus.LENGTH_REQUIRED,
                    "application/json",
                    b'{"error":"missing content-length"}',
                )
                return
            try:
                length = int(raw_length)
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"bad length"}')
                return
            if length < 0 or length > MAX_OTLP_BODY_BYTES:
                code = (
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE
                    if length > MAX_OTLP_BODY_BYTES
                    else HTTPStatus.BAD_REQUEST
                )
                self._send(code, "application/json", b'{"error":"invalid body size"}')
                return
            raw = self.rfile.read(length)
            content_encoding = self.headers.get("Content-Encoding", "").strip().lower()
            if content_encoding not in ("", "identity", "gzip"):
                self._send(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    "application/json",
                    b'{"error":"content-encoding not supported"}',
                )
                return
            if content_encoding == "gzip":
                try:
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                        raw = gz.read(MAX_OTLP_BODY_BYTES + 1)
                except (OSError, EOFError, zlib.error):
                    self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"bad gzip"}')
                    return
                if len(raw) > MAX_OTLP_BODY_BYTES:
                    self._send(
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        "application/json",
                        b'{"error":"invalid body size"}',
                    )
                    return
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            is_proto = ctype == "application/x-protobuf" or (
                ctype != "application/json" and not raw.lstrip().startswith((b"{", b"["))
            )
            try:
                spans = (
                    parse_otlp_proto_bytes(raw)
                    if is_proto
                    else parse_otlp_json_text(raw.decode("utf-8"))
                )
            except (UnicodeDecodeError, ValueError, RuntimeError) as exc:
                err = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(HTTPStatus.BAD_REQUEST, "application/json", err)
                return
            store.insert_spans(spans)
            if is_proto:
                body = ExportTraceServiceResponse().SerializeToString()
                self._send(HTTPStatus.OK, "application/x-protobuf", body)
            else:
                self._send(HTTPStatus.OK, "application/json", b'{"partialSuccess":{}}')

    return ThreadingHTTPServer((host, port), OtlpCollectorHandler)


def listen_otlp(
    repo_path: str | Path,
    *,
    host: str = DEFAULT_OTLP_HOST,
    port: int = DEFAULT_OTLP_PORT,
    cache_dir: str | Path | None = None,
    ndjson_path: str | Path | None = None,
    once: bool = False,
    max_spans: int = DEFAULT_MAX_SPANS,
) -> int:
    """Run passive local OTLP/HTTP collector and/or NDJSON ingestion."""
    if not is_loopback_host(host):
        print(
            f"WARNING: Binding OTLP collector to non-loopback host {host!r}; "
            "trace ingestion is exposed beyond localhost.",
            file=sys.stderr,
        )
    store = RuntimeSpanStore(repo_path, cache_dir=cache_dir, max_spans=max_spans)
    try:
        if ndjson_path is not None:
            count = ingest_ndjson_file(ndjson_path, store)
            print(f"Ingested {count} masked spans from {ndjson_path}")
        if once:
            return 0
        server = create_otlp_server(store, host=host, port=port)
        actual_port = server.server_address[1]
        print(f"Listening for OTLP/HTTP traces on http://{host}:{actual_port}/v1/traces")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
        return 0
    finally:
        store.close()
