"""Regression tests for local server security hardening (serve, debug listen, docs_llm)."""

from __future__ import annotations

import http.client
import io
import socket
import traceback
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.docs_llm import LLMConfig, LLMRequestError, call_llm
from arch_indexer.runtime.collector import RuntimeSpanStore, create_otlp_server, listen_otlp
from arch_indexer.serve import create_server


def _init_docs_repo(tmp_path: Path) -> Path:
    docs = tmp_path / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "flow-viewer.html").write_text("<html><body>viewer</body></html>\n", encoding="utf-8")
    return tmp_path


def _raw_http_request(
    port: int, method: str, path: str, headers: dict[str, str], body: bytes = b""
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True)
        for key, value in headers.items():
            conn.putheader(key, value)
        if body:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp.read()
    finally:
        conn.close()


def test_serve_blocks_dns_rebinding_host_headers(tmp_path: Path) -> None:
    repo = _init_docs_repo(tmp_path)
    server, _state = create_server(repo, host="127.0.0.1", port=0)
    port = server.server_address[1]
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for bad_host in ("evil.com", f"evil.com:{port}", "localhost.evil.com", "192.168.1.50"):
            status, _headers, _body = _raw_http_request(port, "GET", "/", {"Host": bad_host})
            assert status == 403, f"Expected 403 for Host={bad_host!r}, got {status}"

        for method in ("POST", "PUT", "DELETE", "PATCH"):
            status, headers, body = _raw_http_request(port, method, "/", {"Host": "evil.com"})
            assert status == 403, f"Expected 403 for {method} Host='evil.com', got {status}"
            assert int(headers["content-length"]) == len(body)
            assert b"Forbidden" in body

        # Missing Host header must also be rejected
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
            raw_resp = sock.recv(4096)
        assert b"403" in raw_resp.splitlines()[0]

        for good_host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
            status, headers, _body = _raw_http_request(port, "GET", "/", {"Host": good_host})
            assert status == 200, f"Expected 200 for Host={good_host!r}, got {status}"
            csp = headers.get("content-security-policy", "")
            assert "default-src 'self'" in csp
            assert "object-src 'none'" in csp
            assert "frame-ancestors 'none'" in csp
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_debug_listen_blocks_dns_rebinding_and_warns_non_loopback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = RuntimeSpanStore(tmp_path)
    server = create_otlp_server(store, host="127.0.0.1", port=0)
    port = server.server_address[1]
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for bad_host in ("evil.com", f"evil.com:{port}", "localhost.evil.com"):
            status_get, _, _ = _raw_http_request(port, "GET", "/health", {"Host": bad_host})
            assert status_get == 403
            status_post, _, _ = _raw_http_request(
                port,
                "POST",
                "/v1/traces",
                {"Host": bad_host, "Content-Type": "application/json"},
                b'{"resourceSpans":[]}',
            )
            assert status_post == 403

        status_ok, _, _ = _raw_http_request(port, "GET", "/health", {"Host": f"127.0.0.1:{port}"})
        assert status_ok == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        store.close()

    # Non-loopback host opt-in must emit a warning to stderr; loopback must not.
    listen_otlp(tmp_path, host="127.0.0.1", once=True)
    err_loopback = capsys.readouterr().err
    assert "non-loopback" not in err_loopback.lower()

    listen_otlp(tmp_path, host="0.0.0.0", once=True)
    err_non_loopback = capsys.readouterr().err
    assert "warning" in err_non_loopback.lower()
    assert "0.0.0.0" in err_non_loopback


def test_docs_llm_redacts_secrets_in_http_error_excerpts() -> None:
    sk_secret = "sk-" + "proj-" + "abc1234567890abcdefghij"
    custom_secret = "custom-tenant-" + "secret-987654321"
    google_secret = "AI" + "za" + "SyD-1234567890abcdefghij1234567890a"
    body = (
        f"Invalid API key provided: {sk_secret}; "
        f"custom={custom_secret}; "
        f"Authorization: Bearer {custom_secret}; "
        f"goog={google_secret}"
    ).encode()

    url_secret = "http-url-cred-secret"
    err = urllib.error.HTTPError(
        url=f"https://user:{url_secret}@api.openai.com/v1/chat/completions",
        code=401,
        msg="Unauthorized",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(body),
    )
    cfg = LLMConfig(
        provider="openai",
        model="gpt-4o-mini",
        api_key=custom_secret,
        base_url="https://api.openai.com/v1",
        http_max_retries=0,
    )
    with (
        patch("urllib.request.urlopen", side_effect=err),
        pytest.raises(LLMRequestError) as exc_info,
    ):
        call_llm(cfg, system="sys", prompt="hi")

    msg = str(exc_info.value)
    formatted = "".join(traceback.format_exception(exc_info.value))
    assert sk_secret not in msg
    assert custom_secret not in msg
    assert google_secret not in msg
    assert "[REDACTED]" in msg
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True
    assert url_secret not in formatted
    assert sk_secret not in formatted
    assert custom_secret not in formatted


def test_docs_llm_redacts_url_credentials_in_urlerror() -> None:
    cfg = LLMConfig(
        provider="openai",
        model="gpt-4o-mini",
        api_key="my-key-12345",
        base_url="https://user:supersecretpass@example.com/v1",
        http_max_retries=0,
    )
    url_err = urllib.error.URLError("Failed to reach https://user:supersecretpass@example.com/v1")
    with (
        patch("urllib.request.urlopen", side_effect=url_err),
        pytest.raises(LLMRequestError) as exc_info,
    ):
        call_llm(cfg, system="sys", prompt="hi")

    msg = str(exc_info.value)
    formatted = "".join(traceback.format_exception(exc_info.value))
    assert "supersecretpass" not in msg
    assert "supersecretpass" not in formatted
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True
    assert "[REDACTED]" in msg
