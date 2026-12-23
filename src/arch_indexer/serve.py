# SPDX-License-Identifier: FSL-1.1-ALv2
"""Optional read-only stdlib HTTP server for live viewer overlay polling (spec §6.3, §7.1)."""

from __future__ import annotations

import json
import mimetypes
import posixpath
import sys
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from arch_indexer.config import RepoCachePaths
from arch_indexer.runtime.collector import (
    RuntimeSpanStore,
    is_allowed_host_header,
    runtime_db_path,
)
from arch_indexer.runtime.jaeger import fetch_traces
from arch_indexer.runtime.join import join, load_bundle_for_join
from arch_indexer.store import IndexStore
from arch_indexer.viewer.renderer import safe_json_embed

DEFAULT_SERVE_HOST = "127.0.0.1"
DEFAULT_SERVE_PORT = 8765
DEFAULT_POLL_INTERVAL_S = 15
DEFAULT_RUNTIME_DB_POLL_INTERVAL_S = 0.5

_LIVE_OVERLAY_PATHS = frozenset({"arch/runtime-overlay.v1.json", "arch/runtime-overlay.v1.js"})

_VIEWER_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "worker-src 'self' blob:; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)

_MIME_OVERRIDES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}


class LiveOverlayState:
    """Thread-safe holder for optional in-memory Jaeger or runtime.db polling state."""

    def __init__(
        self,
        repo: Path,
        docs_dir: Path,
        *,
        jaeger_url: str | None = None,
        service: str | None = None,
        lookback_s: int = 3600,
        limit: int = 200,
        path_map: list[str] | None = None,
        cache_dir: str | None = None,
        poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
        from_runtime_db: bool | None = None,
    ) -> None:
        self.repo = repo
        self.docs_dir = docs_dir
        self.jaeger_url = jaeger_url
        self.service = service
        self.lookback_s = lookback_s
        self.limit = limit
        self.path_map = path_map or []
        self.cache_dir = cache_dir
        self.poll_interval_s = poll_interval_s
        self.from_runtime_db = False if jaeger_url else from_runtime_db
        self.runtime_db = runtime_db_path(repo, cache_dir)
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._overlay: dict[str, Any] | None = None
        self._last_error: str | None = None
        self._last_runtime_cursor: int | None = None

    def is_runtime_db_active(self) -> bool:
        if self.jaeger_url:
            return False
        if self.from_runtime_db is True:
            return True
        if self.from_runtime_db is False:
            return False
        return self.runtime_db.is_file()

    def _join_spans(self, spans: Any, *, source: Any) -> dict[str, Any]:
        overview, chunks = load_bundle_for_join(self.docs_dir)
        cache_paths = RepoCachePaths.from_repo(self.repo, cache_dir_override=self.cache_dir)
        if cache_paths.index_db.is_file():
            with IndexStore(cache_paths.index_db, read_only=True) as store:
                return join(
                    spans,
                    overview,
                    chunks,
                    store=store,
                    path_map=self.path_map,
                    source=source,
                )
        return join(
            spans,
            overview,
            chunks,
            store=None,
            path_map=self.path_map,
            source=source,
        )

    def refresh_from_jaeger(self) -> dict[str, Any] | None:
        if not self.jaeger_url or not self.service:
            return None
        try:
            spans = fetch_traces(
                self.jaeger_url,
                self.service,
                lookback_s=self.lookback_s,
                limit=self.limit,
            )
            overlay = self._join_spans(spans, source=spans.source)
            with self._lock:
                self._overlay = overlay
                self._last_error = None
            return overlay
        except Exception as exc:
            sys.stderr.write(f"Warning: live runtime overlay refresh failed: {exc}\n")
            with self._lock:
                self._last_error = str(exc)
            return None

    def refresh_from_runtime_db(self) -> dict[str, Any] | None:
        if not self.is_runtime_db_active():
            return None
        with self._refresh_lock:
            try:
                if not self.runtime_db.is_file():
                    with self._lock:
                        if self._overlay is not None:
                            self._last_error = f"Runtime store not found: {self.runtime_db}"
                    return None
                with RuntimeSpanStore(
                    self.repo, cache_dir=self.cache_dir, read_only=True
                ) as rstore:
                    row = rstore.conn.execute(
                        "SELECT COALESCE(MAX(id), 0) FROM runtime_spans"
                    ).fetchone()
                    max_id = int(row[0]) if row is not None else 0
                    with self._lock:
                        if (
                            self._last_runtime_cursor == max_id
                            and self._last_error is None
                            and self._overlay is not None
                        ):
                            return self._overlay
                    if max_id == 0:
                        with self._lock:
                            self._overlay = None
                            self._last_error = None
                            self._last_runtime_cursor = 0
                        return None
                    spans = rstore.load_spans(service=self.service)
                    db_name = rstore.db_path.name
                source_info = {
                    "kind": "runtime-db",
                    "uri_redacted": db_name,
                    "service_names": sorted(
                        {str(s["service_name"]) for s in spans if s.get("service_name")}
                    ),
                }
                overlay = self._join_spans(spans, source=source_info)
                with self._lock:
                    self._overlay = overlay
                    self._last_error = None
                    self._last_runtime_cursor = max_id
                return overlay
            except Exception as exc:
                sys.stderr.write(f"Warning: live runtime.db overlay refresh failed: {exc}\n")
                with self._lock:
                    self._last_error = str(exc)
                return None

    def get_overlay_snapshot(self) -> tuple[dict[str, Any] | None, str | None]:
        with self._lock:
            return self._overlay, self._last_error


def _make_handler(
    docs_root: Path, live_state: LiveOverlayState | None, *, bound_host: str = DEFAULT_SERVE_HOST
) -> type[BaseHTTPRequestHandler]:
    resolved_root = docs_root.resolve()

    class ReadOnlyViewerHandler(BaseHTTPRequestHandler):
        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            *,
            send_body: bool = True,
            no_store: bool = False,
            headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", _VIEWER_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            if no_store:
                self.send_header("Cache-Control", "no-store")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def _handle_read(self, *, send_body: bool) -> None:
            if not is_allowed_host_header(self.headers.get("Host"), bound_host=bound_host):
                self._send_bytes(
                    HTTPStatus.FORBIDDEN,
                    "text/plain; charset=utf-8",
                    b"Forbidden: invalid Host header\n",
                    send_body=send_body,
                )
                return
            raw_path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
            if "\x00" in raw_path:
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid path")
                return
            stripped = raw_path.lstrip("/")
            if not stripped:
                rel_path = "flow-viewer.html"
            else:
                norm = posixpath.normpath(stripped)
                if norm == ".":
                    rel_path = "flow-viewer.html"
                elif norm == ".." or norm.startswith("../"):
                    self.send_error(HTTPStatus.NOT_FOUND, "Not found")
                    return
                else:
                    rel_path = norm

            if (
                live_state is not None
                and (live_state.jaeger_url or live_state.is_runtime_db_active())
                and rel_path in _LIVE_OVERLAY_PATHS
            ):
                if live_state.is_runtime_db_active():
                    live_state.refresh_from_runtime_db()
                overlay, error = live_state.get_overlay_snapshot()
                if overlay is None:
                    self._send_bytes(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        "text/plain; charset=utf-8",
                        b"Live runtime overlay unavailable\n",
                        send_body=send_body,
                        no_store=True,
                    )
                    return
                if rel_path == "arch/runtime-overlay.v1.json":
                    data = (
                        json.dumps(overlay, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
                    ).encode("utf-8")
                    content_type = "application/json; charset=utf-8"
                else:
                    data = (
                        f"window.__ARCH_RUNTIME__ = {safe_json_embed(overlay, compact=True)};\n"
                    ).encode()
                    content_type = "application/javascript; charset=utf-8"
                self._send_bytes(
                    HTTPStatus.OK,
                    content_type,
                    data,
                    send_body=send_body,
                    no_store=True,
                    headers={"X-Arch-Overlay-Status": "stale" if error is not None else "fresh"},
                )
                return

            try:
                target = (resolved_root / rel_path).resolve()
            except (OSError, ValueError):
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid path")
                return
            if not target.is_relative_to(resolved_root) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Not found")
                return

            ext = target.suffix.lower()
            ctype = (
                _MIME_OVERRIDES.get(ext)
                or mimetypes.guess_type(target.name)[0]
                or "application/octet-stream"
            )
            data = target.read_bytes()
            self._send_bytes(
                HTTPStatus.OK,
                ctype,
                data,
                send_body=send_body,
                no_store=rel_path.startswith("arch/runtime-overlay"),
            )

        def do_GET(self) -> None:
            self._handle_read(send_body=True)

        def do_HEAD(self) -> None:
            self._handle_read(send_body=False)

        def _reject_write(self) -> None:
            if not is_allowed_host_header(self.headers.get("Host"), bound_host=bound_host):
                self._send_bytes(
                    HTTPStatus.FORBIDDEN,
                    "text/plain; charset=utf-8",
                    b"Forbidden: invalid Host header\n",
                    send_body=False,
                )
                return
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Security-Policy", _VIEWER_CSP)
            self.end_headers()

        do_POST = _reject_write
        do_PUT = _reject_write
        do_DELETE = _reject_write
        do_PATCH = _reject_write

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ReadOnlyViewerHandler


def create_server(
    repo_path: str | Path,
    *,
    docs_dir: str | Path = "docs",
    host: str = DEFAULT_SERVE_HOST,
    port: int = DEFAULT_SERVE_PORT,
    jaeger_url: str | None = None,
    service: str | None = None,
    lookback_s: int = 3600,
    limit: int = 200,
    path_map: list[str] | None = None,
    cache_dir: str | None = None,
    poll_interval_s: float | None = None,
    from_runtime_db: bool | None = None,
) -> tuple[ThreadingHTTPServer, LiveOverlayState]:
    """Create a read-only ``ThreadingHTTPServer`` serving ``docs_dir`` over HTTP."""
    repo = Path(repo_path)
    docs = Path(docs_dir)
    if not docs.is_absolute():
        docs = repo / docs
    if not docs.is_dir():
        raise FileNotFoundError(f"Docs directory not found: {docs}")

    resolved_poll = (
        poll_interval_s
        if poll_interval_s is not None
        else (DEFAULT_POLL_INTERVAL_S if jaeger_url else DEFAULT_RUNTIME_DB_POLL_INTERVAL_S)
    )
    live_state = LiveOverlayState(
        repo=repo,
        docs_dir=docs,
        jaeger_url=jaeger_url,
        service=service,
        lookback_s=lookback_s,
        limit=limit,
        path_map=path_map,
        cache_dir=cache_dir,
        poll_interval_s=resolved_poll,
        from_runtime_db=from_runtime_db,
    )
    if jaeger_url and service:
        live_state.refresh_from_jaeger()
    elif live_state.is_runtime_db_active():
        live_state.refresh_from_runtime_db()

    handler_cls = _make_handler(docs, live_state, bound_host=host)
    server = ThreadingHTTPServer((host, port), handler_cls)
    return server, live_state


def serve_viewer(
    repo_path: str | Path,
    *,
    docs_dir: str | Path = "docs",
    host: str = DEFAULT_SERVE_HOST,
    port: int = DEFAULT_SERVE_PORT,
    jaeger_url: str | None = None,
    service: str | None = None,
    lookback_s: int = 3600,
    limit: int = 200,
    path_map: list[str] | None = None,
    cache_dir: str | None = None,
    poll_interval_s: float | None = None,
    from_runtime_db: bool | None = None,
) -> int:
    """Run the optional read-only viewer server until interrupted."""
    server, live_state = create_server(
        repo_path,
        docs_dir=docs_dir,
        host=host,
        port=port,
        jaeger_url=jaeger_url,
        service=service,
        lookback_s=lookback_s,
        limit=limit,
        path_map=path_map,
        cache_dir=cache_dir,
        poll_interval_s=poll_interval_s,
        from_runtime_db=from_runtime_db,
    )
    stop_event = threading.Event()
    poller: threading.Thread | None = None
    effective_poll = live_state.poll_interval_s
    if jaeger_url and service and effective_poll > 0:

        def _poll_loop() -> None:
            while not stop_event.wait(effective_poll):
                live_state.refresh_from_jaeger()

        poller = threading.Thread(target=_poll_loop, daemon=True)
        poller.start()
    elif not jaeger_url and from_runtime_db is not False and effective_poll > 0:

        def _runtime_poll_loop() -> None:
            while not stop_event.wait(effective_poll):
                if live_state.is_runtime_db_active():
                    live_state.refresh_from_runtime_db()

        poller = threading.Thread(target=_runtime_poll_loop, daemon=True)
        poller.start()

    bound_host, bound_port = server.server_address[:2]
    print(f"Serving arch-indexer viewer at http://{bound_host}:{bound_port}/flow-viewer.html")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()
        if poller is not None:
            poller.join(timeout=1.0)
    return 0
