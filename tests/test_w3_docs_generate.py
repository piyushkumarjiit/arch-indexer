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
from arch_indexer.docs_llm import (
    LLMConfig,
    LLMConfigError,
    LLMRequestError,
    call_llm,
    resolve_llm_config,
)
from arch_indexer.docs_runner import _collect_gate_errors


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


def test_resolve_llm_config_openai_base_url_does_not_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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

    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:9999/v1")

    with pytest.raises(LLMConfigError):
        resolve_llm_config(provider="gemini")

    monkeypatch.setenv("GEMINI_API_KEY", "gem-123")
    gem_cfg = resolve_llm_config(provider="gemini")
    assert gem_cfg.provider == "gemini"
    assert gem_cfg.base_url == "https://generativelanguage.googleapis.com/v1beta"

    monkeypatch.setenv("ANTHROPIC_API_KEY", "ant-123")
    ant_cfg = resolve_llm_config(provider="anthropic")
    assert ant_cfg.provider == "anthropic"
    assert ant_cfg.base_url == "https://api.anthropic.com/v1"

    inferred_cfg = resolve_llm_config()
    assert inferred_cfg.provider == "openai"
    assert inferred_cfg.base_url == "http://127.0.0.1:9999/v1"


def test_call_llm_rejects_null_or_non_string_content() -> None:
    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        path = req["path"]
        if path.endswith("/chat/completions"):
            return 200, {"choices": [{"message": {"content": None}}]}
        if ":generateContent" in path:
            return 200, {"candidates": [{"content": {"parts": [{"text": None}]}}]}
        if path.endswith("/messages"):
            return 200, {"content": [{"text": None}]}
        return 404, {"error": "unknown"}

    server, _state, base = _start_mock_server(_handle)
    try:
        for provider, model in (
            ("openai", "gpt-4o-mini"),
            ("gemini", "gemini-2.5-flash"),
            ("anthropic", "claude-sonnet-4-20250514"),
        ):
            with pytest.raises(LLMRequestError):
                call_llm(
                    LLMConfig(provider=provider, model=model, api_key="k", base_url=base),
                    system="",
                    prompt="hi",
                )
    finally:
        server.shutdown()
        server.server_close()


def test_docs_generate_clears_stale_drafts_and_skips_empty_packets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "sample_repo_stale"
    _create_sample_repo(repo)
    cache_dir = tmp_path / "cache_stale"

    from arch_indexer.config import RepoCachePaths

    stale_dir = (
        RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).repo_cache_dir / "drafts"
    )
    stale_dir.mkdir(parents=True, exist_ok=True)
    (stale_dir / "stale-old-packet.md").write_text("corrupt stale draft\n", encoding="utf-8")

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        messages = req["body"].get("messages", [])
        prompt = "\n".join(str(m.get("content", "")) for m in messages)
        if "descriptions.json" in prompt:
            return 200, {"choices": [{"message": {"content": _render_describe_response(prompt)}}]}
        return 200, {
            "choices": [{"message": {"content": _render_packet_response(prompt, broken=False)}}]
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
            ]
        )
    finally:
        server.shutdown()
        server.server_close()

    assert rc == 0
    assert not stale_dir.exists()
    assert not (repo / ".arch-indexer-drafts").exists()

    empty_repo = tmp_path / "empty_packets_repo"
    _create_sample_repo(empty_repo)
    empty_cache = tmp_path / "empty_cache"
    monkeypatch.setattr("arch_indexer.docs_runner.run_plan", lambda *_a, **_kw: 0)
    from arch_indexer.config import RepoCachePaths

    cache_paths = RepoCachePaths.from_repo(empty_repo, cache_dir_override=empty_cache)
    cache_paths.work_plan_json.parent.mkdir(parents=True, exist_ok=True)
    cache_paths.work_plan_json.write_text(json.dumps({"packets": []}), encoding="utf-8")

    server2, _state2, base2 = _start_mock_server(_handle)
    try:
        rc2 = cli.main(
            [
                "docs",
                "generate",
                str(empty_repo),
                "--offline",
                "--cache-dir",
                str(empty_cache),
                "--provider",
                "openai",
                "--model",
                "mock-model",
                "--base-url",
                f"{base2}/v1",
            ]
        )
    finally:
        server2.shutdown()
        server2.server_close()

    assert rc2 == 0
    assert not (empty_repo / ".arch-indexer-drafts").exists()


def test_collect_gate_errors_ignores_nonfailing_style_findings(tmp_path: Path) -> None:
    repo = tmp_path / "repo_style"
    _create_sample_repo(repo)
    cache_dir = tmp_path / "cache_style"
    from arch_indexer.indexer import run_index

    assert run_index(repo, offline=True, cache_dir=cache_dir) in (0, 2)

    design_path = repo / "docs" / "DESIGN.md"
    design_path.parent.mkdir(parents=True, exist_ok=True)
    design_path.write_text(
        "# Design\n\n"
        "<!-- SECTION:design-sec2:START -->\n"
        "The API is responsible for handling requests [^1].\n"
        "<!-- SECTION:design-sec2:END -->\n\n"
        "[^1]: `missing.py:1` — `missing`\n",
        encoding="utf-8",
    )

    assert run_check_style(repo, cache_dir=cache_dir, report_missing_docs=False) == 0
    errors = _collect_gate_errors(repo, docs_dir="docs", cache_dir=cache_dir, assemble_err="")
    flattened = [msg for msgs in errors.values() for msg in msgs]
    assert any("missing.py" in msg or "CITATION" in msg or "CITE" in msg for msg in flattened)
    assert not any("STYLE-" in msg for msg in flattened)


def test_packet_payload_emits_cited_files_and_masked_source_excerpts(tmp_path: Path) -> None:
    from arch_indexer.config import RepoCachePaths
    from arch_indexer.indexer import run_index
    from arch_indexer.planner import run_plan

    repo = tmp_path / "repo_excerpts"
    _create_sample_repo(repo)
    secret_val = "ghp" + "_" + "1234567890abcdefghij1234567890"
    padding = "\n" * 15
    (repo / "app.py").write_text(
        (repo / "app.py").read_text(encoding="utf-8")
        + padding
        + "def get_api_token() -> str:\n"
        + f'    return "{secret_val}"\n',
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache_excerpts"
    assert run_index(repo, offline=True, cache_dir=cache_dir) in (0, 2)
    assert run_plan(repo, cache_dir=cache_dir) == 0

    plan_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).work_plan_json
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    mod_packets = [p for p in plan["packets"] if p.get("assigned_modules")]
    assert mod_packets
    for pkt in mod_packets:
        assert "cited_files" in pkt and "app.py" in pkt["cited_files"]
        excerpts = pkt.get("source_excerpts") or []
        assert excerpts
        assert all(re.match(r"^[^:]+:\d+-\d+$", ex.get("span", "")) for ex in excerpts)
        symbol_excerpts = [ex for ex in excerpts if ex.get("symbol")]
        assert symbol_excerpts
        assert any(int(ex["start_line"]) > 20 for ex in symbol_excerpts)
        assert any(ex.get("symbol", "").endswith("get_api_token") for ex in symbol_excerpts)
        combined = "\n".join(ex.get("text", "") for ex in excerpts)
        assert re.search(r"^\d+:\s", combined, re.MULTILINE)
        assert secret_val not in combined
        assert "[REDACTED]" in combined


def test_docs_generate_prompt_schema_masked_excerpts_and_clean_repo(tmp_path: Path) -> None:
    from arch_indexer.config import RepoCachePaths

    repo = tmp_path / "repo_clean"
    _create_sample_repo(repo)
    secret_val = "sk" + "-ant-" + "secret1234567890abcdefghij"
    (repo / "app.py").write_text(
        (repo / "app.py").read_text(encoding="utf-8")
        + "\ndef get_anthropic_key() -> str:\n"
        + f'    return "{secret_val}"\n',
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache_clean"
    packet_prompts: list[str] = []

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        messages = req["body"].get("messages", [])
        prompt = "\n".join(str(m.get("content", "")) for m in messages)
        if "descriptions.json" in prompt:
            return 200, {"choices": [{"message": {"content": _render_describe_response(prompt)}}]}
        packet_prompts.append(prompt)
        return 200, {
            "choices": [{"message": {"content": _render_packet_response(prompt, broken=False)}}]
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
            ]
        )
    finally:
        server.shutdown()
        server.server_close()

    assert rc == 0
    assert packet_prompts
    for prompt in packet_prompts:
        assert "YAML front-matter" in prompt
        assert "Do NOT emit <!-- AUTO-DIAGRAM" in prompt
        assert "Do not emit <!-- AUTO-DIAGRAM" in prompt
        assert "```mermaid" in prompt
        assert "check-style" in prompt
        if '"assigned_modules": []' not in prompt:
            assert re.search(r"app\.py:\d+-\d+", prompt)
            assert secret_val not in prompt
            assert "[REDACTED]" in prompt

    assert not (repo / ".arch-indexer-drafts").exists()
    assert not list(repo.rglob("*.drafts"))
    cache_drafts = (
        RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).repo_cache_dir / "drafts"
    )
    assert not list(cache_drafts.glob("*.md")) if cache_drafts.exists() else True
