"""Tests for W3-4: One-step readable docs generation (``arch-indexer docs generate``)."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from arch_indexer import cli
from arch_indexer.checks.citations import run_check_citations
from arch_indexer.checks.mermaid import run_check_mermaid
from arch_indexer.checks.style import run_check_style
from arch_indexer.docs_llm import LLMConfig, LLMConfigError, call_llm, resolve_llm_config


class _MockLLMState:
    def __init__(self, handler_fn: Any) -> None:
        self.handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()


def _start_mock_server(handler_fn: Any) -> tuple[ThreadingHTTPServer, _MockLLMState, str]:
    state = _MockLLMState(handler_fn)

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            body = json.loads(raw) if raw else {}
            req_record = {
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
            with state.lock:
                state.requests.append(req_record)
            status, payload = state.handler_fn(req_record)
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, state, f"http://{host}:{port}"


def test_llm_providers_openai_gemini_anthropic() -> None:
    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        path = req["path"]
        if path.endswith("/chat/completions"):
            assert req["headers"].get("authorization") == "Bearer sk-openai"
            return 200, {"choices": [{"message": {"content": "openai-ok"}}]}
        if ":generateContent" in path:
            assert req["headers"].get("x-goog-api-key") == "sk-gemini"
            return 200, {"candidates": [{"content": {"parts": [{"text": "gemini-ok"}]}}]}
        if path.endswith("/messages"):
            assert req["headers"].get("x-api-key") == "sk-anthropic"
            assert req["headers"].get("anthropic-version") == "2023-06-01"
            return 200, {"content": [{"text": "anthropic-ok"}]}
        return 404, {"error": "unknown path"}

    server, _state, base = _start_mock_server(_handle)
    try:
        assert (
            call_llm(
                LLMConfig(
                    provider="openai", model="gpt-4o-mini", api_key="sk-openai", base_url=base
                ),
                system="sys",
                prompt="hi",
            )
            == "openai-ok"
        )
        assert (
            call_llm(
                LLMConfig(
                    provider="gemini", model="gemini-2.5-flash", api_key="sk-gemini", base_url=base
                ),
                system="sys",
                prompt="hi",
            )
            == "gemini-ok"
        )
        assert (
            call_llm(
                LLMConfig(
                    provider="anthropic",
                    model="claude-sonnet-4-20250514",
                    api_key="sk-anthropic",
                    base_url=base,
                ),
                system="sys",
                prompt="hi",
            )
            == "anthropic-ok"
        )
    finally:
        server.shutdown()
        server.server_close()


def test_resolve_llm_config_env_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "ARCH_INDEXER_LLM_PROVIDER",
        "ARCH_INDEXER_LLM_MODEL",
        "ARCH_INDEXER_LLM_BASE_URL",
        "ARCH_INDEXER_LLM_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(LLMConfigError):
        resolve_llm_config()

    monkeypatch.setenv("GEMINI_API_KEY", "gem-123")
    cfg = resolve_llm_config()
    assert cfg.provider == "gemini"
    assert cfg.api_key == "gem-123"

    with pytest.raises(LLMConfigError):
        call_llm(
            LLMConfig(
                provider="openai",
                model="m",
                api_key="k",
                base_url="file:///etc/passwd",
            ),
            system="",
            prompt="hi",
        )


def _create_sample_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text(
        '"""Sample app module."""\n\n\n'
        "def greet(name: str) -> str:\n"
        '    """Return a greeting."""\n'
        '    return f"Hello, {name}"\n\n\n'
        "def compute_total(items: list[int]) -> int:\n"
        '    """Sum integer items."""\n'
        "    return sum(items)\n",
        encoding="utf-8",
    )


def _render_describe_response(prompt: str) -> str:
    ids_m = re.search(r"ENTRY_IDS:\s*(\[[^\n]+\])", prompt)
    ids = json.loads(ids_m.group(1)) if ids_m else re.findall(r'"id":\s*"([^"]+)"', prompt)
    entries: dict[str, Any] = {}
    for eid in ids:
        entries[eid] = {
            "summary": "Core application module handles greetings and totals.",
            "details": "Provides greet and compute_total helpers.",
            "status": "fresh",
            "citations": ["app.py:4"],
        }
    return json.dumps({"entries": entries})


def _render_packet_response(prompt: str, *, broken: bool) -> str:
    pkt_m = re.search(r"packet_id:\s*(\S+)", prompt)
    doc_m = re.search(r"target_doc:\s*(\S+)", prompt)
    sec_m = re.search(r"section_ids:\s*(\[[^\n]+\])", prompt)
    packet_id = pkt_m.group(1) if pkt_m else "pkt-1"
    target_doc = doc_m.group(1) if doc_m else "DESIGN.md"
    section_ids = json.loads(sec_m.group(1)) if sec_m else ["design-sec2"]

    lines = [
        "---",
        f"packet_id: {packet_id}",
        f"target_doc: {target_doc}",
        f"section_ids: {json.dumps(section_ids)}",
        "---",
        "",
    ]
    for idx, sec_id in enumerate(section_ids, start=1):
        lines.append(f"<!-- SECTION:{sec_id}:START -->")
        if broken:
            lines.append(
                f"The `PhantomHelperService` handles `greet` requests in this slice [^{idx}]."
            )
        else:
            lines.append(f"The `greet` function formats user greetings in this slice [^{idx}].")
        lines.append(f"<!-- SECTION:{sec_id}:END -->")
        lines.append("")

    for idx, _sec_id in enumerate(section_ids, start=1):
        if broken:
            lines.append(f"[^{idx}]: `nonexistent_file.py:999` — `PhantomHelperService`")
        else:
            lines.append(f"[^{idx}]: `app.py:4` — `greet`")
    return "\n".join(lines) + "\n"


def test_docs_generate_repairs_broken_citation_and_fact01_on_retry_1(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    _create_sample_repo(repo)
    cache_dir = tmp_path / "cache"

    packet_attempts: dict[str, int] = {}
    lock = threading.Lock()

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        messages = req["body"].get("messages", [])
        prompt = "\n".join(str(m.get("content", "")) for m in messages)
        if "descriptions.json" in prompt:
            return 200, {"choices": [{"message": {"content": _render_describe_response(prompt)}}]}

        pkt_m = re.search(r"packet_id:\s*(\S+)", prompt)
        packet_id = pkt_m.group(1) if pkt_m else "unknown"
        with lock:
            attempt = packet_attempts.get(packet_id, 0) + 1
            packet_attempts[packet_id] = attempt

        if attempt == 1:
            content = _render_packet_response(prompt, broken=True)
        else:
            assert "nonexistent_file.py" in prompt or "FACT-01" in prompt
            content = _render_packet_response(prompt, broken=False)
        return 200, {"choices": [{"message": {"content": content}}]}

    server, _state, base = _start_mock_server(_handle)
    try:
        rc = cli.main(
            [
                "docs",
                "generate",
                str(repo),
                "--offline",
                "--cache-dir",
                str(cache_dir),
                "--provider",
                "openai",
                "--model",
                "mock-model",
                "--base-url",
                f"{base}/v1",
                "--max-retries",
                "2",
            ]
        )
    finally:
        server.shutdown()
        server.server_close()

    assert rc == 0
    assert packet_attempts
    assert any(count == 2 for count in packet_attempts.values())

    assert run_check_citations(repo, cache_dir=cache_dir, require_complete=True) == 0
    assert run_check_mermaid(repo, cache_dir=cache_dir) == 0
    assert run_check_style(repo, cache_dir=cache_dir) == 0


def test_docs_generate_stops_after_max_retries(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo_fail"
    _create_sample_repo(repo)
    cache_dir = tmp_path / "cache_fail"

    packet_attempts: dict[str, int] = {}
    lock = threading.Lock()

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        messages = req["body"].get("messages", [])
        prompt = "\n".join(str(m.get("content", "")) for m in messages)
        if "descriptions.json" in prompt:
            return 200, {"choices": [{"message": {"content": _render_describe_response(prompt)}}]}

        pkt_m = re.search(r"packet_id:\s*(\S+)", prompt)
        packet_id = pkt_m.group(1) if pkt_m else "unknown"
        with lock:
            packet_attempts[packet_id] = packet_attempts.get(packet_id, 0) + 1
        return 200, {
            "choices": [{"message": {"content": _render_packet_response(prompt, broken=True)}}]
        }

    server, _state, base = _start_mock_server(_handle)
    try:
        rc = cli.main(
            [
                "docs",
                "generate",
                str(repo),
                "--offline",
                "--cache-dir",
                str(cache_dir),
                "--provider",
                "openai",
                "--model",
                "mock-model",
                "--base-url",
                f"{base}/v1",
                "--max-retries",
                "2",
            ]
        )
    finally:
        server.shutdown()
        server.server_close()

    assert rc == 3
    assert packet_attempts
    assert all(count == 3 for count in packet_attempts.values())
