"""Tests for G-2a: strict cross-family ``verify-claims`` wired into ``docs generate``."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from arch_indexer import cli
from arch_indexer.docs_llm import resolve_llm_config


def _mock_server(handler_fn: Any) -> tuple[ThreadingHTTPServer, str]:
    class _H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or "{}")
            status, payload = handler_fn(self.path, body)
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://{srv.server_address[0]}:{srv.server_address[1]}"


def _writer_reply(prompt: str) -> str:
    if "descriptions.json" in prompt:
        ids = json.loads((re.search(r"ENTRY_IDS:\s*(\[[^\n]+\])", prompt) or ["", "[]"])[1])
        entry = {
            "summary": "Handles sample logic.",
            "details": "Greet.",
            "status": "fresh",
            "citations": ["app.py:1"],
        }
        return json.dumps({"entries": {eid: entry for eid in ids}})
    pkt = (re.search(r"packet_id:\s*(\S+)", prompt) or ["", "pkt-1"])[1]
    doc = (re.search(r"target_doc:\s*(\S+)", prompt) or ["", "DESIGN.md"])[1]
    secs = json.loads((re.search(r"section_ids:\s*(\[[^\n]+\])", prompt) or ["", "[]"])[1])
    body = [f"---\npacket_id: {pkt}\ntarget_doc: {doc}\nsection_ids: {json.dumps(secs)}\n---\n"]
    body += [
        f"<!-- SECTION:{s}:START -->\nThe `greet` function runs [^{i}].\n<!-- SECTION:{s}:END -->\n"
        for i, s in enumerate(secs, 1)
    ]
    return "\n".join(body + [f"[^{i}]: `app.py:1` — `greet`" for i in range(1, len(secs) + 1)])


def _run_dual(
    tmp_path: Path, *, judge_provider: str, judge_model: str, verdict: str
) -> tuple[int, list[str], Path]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def greet(x: str) -> str:\n    return x\n", encoding="utf-8")
    judge_calls: list[str] = []

    def _w(path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        assert ":generateContent" in path
        txt = _writer_reply(body["contents"][0]["parts"][0]["text"])
        return 200, {"candidates": [{"content": {"parts": [{"text": txt}]}}]}

    def _j(_p: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        key = (re.search(r"Verify claim ([^\n.]+)\.", body["messages"][-1]["content"]) or ["", ""])[
            1
        ]
        judge_calls.append(key)
        rep = json.dumps({"key": key, "verdict": verdict, "evidence": "app.py:1", "note": ""})
        return 200, {"choices": [{"message": {"content": rep}}]}

    w_srv, w_url = _mock_server(_w)
    j_srv, j_url = _mock_server(_j)
    try:
        rc = cli.main(
            [
                "docs",
                "generate",
                str(repo),
                "--cache-dir",
                str(cache_dir),
                "--provider",
                "gemini",
                "--model",
                "gemini-2.5-flash",
                "--base-url",
                w_url,
                "--verify-claims",
                "--judge-provider",
                judge_provider,
                "--judge-model",
                judge_model,
                "--judge-base-url",
                j_url,
            ]
        )
    finally:
        for s in (w_srv, j_srv):
            s.shutdown()
            s.server_close()
    return rc, judge_calls, cache_dir


@pytest.mark.parametrize("judge_model", ["qwen2.5:14b", "deepseek-chat"])
def test_docs_generate_verify_claims_cross_family_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], judge_model: str
) -> None:
    rc, judge_calls, cache_dir = _run_dual(
        tmp_path, judge_provider="openai", judge_model=judge_model, verdict="supported"
    )
    assert rc == 0 and judge_calls
    summary = json.loads([ln for ln in capsys.readouterr().out.splitlines() if ln.strip()][-1])
    assert summary["verify_claims"]["passed"] is True
    assert summary["verify_claims"]["judge_models"] == [judge_model]
    assert list(cache_dir.rglob("claims-plan.json")) and list(
        cache_dir.rglob("claims-verdicts.jsonl")
    )


def test_docs_generate_verify_claims_same_family_refuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, judge_calls, _ = _run_dual(
        tmp_path, judge_provider="gemini", judge_model="gemini-2.5-pro", verdict="supported"
    )
    assert rc == 1 and not judge_calls
    assert "must differ in family" in capsys.readouterr().err


def test_docs_generate_verify_claims_gate_failure_returns_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, judge_calls, _ = _run_dual(
        tmp_path, judge_provider="openai", judge_model="qwen2.5:14b", verdict="contradicted"
    )
    assert rc == 3 and judge_calls
    assert "contradicted" in capsys.readouterr().err


def test_docs_generate_verify_claims_rerun_empty_packets_still_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def greet(x: str) -> str:\n    return x\n", encoding="utf-8")
    verdict_mode = ["contradicted"]
    judge_calls: list[str] = []

    def _w(path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        assert ":generateContent" in path
        txt = _writer_reply(body["contents"][0]["parts"][0]["text"])
        return 200, {"candidates": [{"content": {"parts": [{"text": txt}]}}]}

    def _j(_p: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        key = (re.search(r"Verify claim ([^\n.]+)\.", body["messages"][-1]["content"]) or ["", ""])[
            1
        ]
        judge_calls.append(key)
        rep = json.dumps(
            {"key": key, "verdict": verdict_mode[0], "evidence": "app.py:1", "note": ""}
        )
        return 200, {"choices": [{"message": {"content": rep}}]}

    w_srv, w_url = _mock_server(_w)
    j_srv, j_url = _mock_server(_j)
    args = [
        "docs",
        "generate",
        str(repo),
        "--cache-dir",
        str(cache_dir),
        "--provider",
        "gemini",
        "--model",
        "gemini-2.5-flash",
        "--base-url",
        w_url,
        "--verify-claims",
        "--judge-provider",
        "openai",
        "--judge-model",
        "qwen2.5:14b",
        "--judge-base-url",
        j_url,
    ]
    try:
        assert cli.main(args) == 3
        first_calls = len(judge_calls)
        assert first_calls > 0
        capsys.readouterr()

        # Re-run with no source changes (work-plan packets == []): must still verify and fail.
        assert cli.main(args) == 3
        assert len(judge_calls) > first_calls
        capsys.readouterr()

        # Re-run with passing judge on empty packets: must pass and emit verify_claims summary.
        verdict_mode[0] = "supported"
        assert cli.main(args) == 0
        summary = json.loads([ln for ln in capsys.readouterr().out.splitlines() if ln.strip()][-1])
        assert summary["verify_claims"]["passed"] is True
        assert "judge_llm_summary" in summary
    finally:
        for s in (w_srv, j_srv):
            s.shutdown()
            s.server_close()


def test_docs_generate_verify_claims_ignores_writer_arch_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def greet(x: str) -> str:\n    return x\n", encoding="utf-8")
    seen_judge_headers: list[tuple[str | None, str]] = []

    def _w(_p: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        txt = _writer_reply(body["messages"][-1]["content"])
        return 200, {"choices": [{"message": {"content": txt}}]}

    class _JudgeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or "{}")
            seen_judge_headers.append((self.headers.get("x-api-key"), str(body.get("model") or "")))
            key = (
                re.search(r"Verify claim ([^\n.]+)\.", body["messages"][-1]["content"]) or ["", ""]
            )[1]
            rep = json.dumps(
                {"key": key, "verdict": "supported", "evidence": "app.py:1", "note": ""}
            )
            data = json.dumps({"content": [{"text": rep}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    w_srv, w_url = _mock_server(_w)
    j_srv = ThreadingHTTPServer(("127.0.0.1", 0), _JudgeHandler)
    threading.Thread(target=j_srv.serve_forever, daemon=True).start()
    j_url = f"http://{j_srv.server_address[0]}:{j_srv.server_address[1]}"

    monkeypatch.setenv("ARCH_INDEXER_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ARCH_INDEXER_LLM_BASE_URL", w_url)
    monkeypatch.setenv("ARCH_INDEXER_LLM_API_KEY", "writer-secret-key")
    monkeypatch.setenv("ARCH_INDEXER_LLM_MODEL", "qwen2.5:14b")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "judge-anthropic-key")
    monkeypatch.setenv("GEMINI_API_KEY", "judge-gemini-key")

    try:
        gem_cfg = resolve_llm_config(provider="gemini", use_generic_env=False)
        assert gem_cfg.base_url == "https://generativelanguage.googleapis.com/v1beta"
        assert gem_cfg.api_key == "judge-gemini-key"
        assert gem_cfg.model != "qwen2.5:14b"

        rc = cli.main(
            [
                "docs",
                "generate",
                str(repo),
                "--cache-dir",
                str(cache_dir),
                "--verify-claims",
                "--judge-provider",
                "anthropic",
                "--judge-base-url",
                j_url,
            ]
        )
        assert rc == 0
        assert seen_judge_headers
        assert all(key == "judge-anthropic-key" for key, _ in seen_judge_headers)
        assert all(model != "qwen2.5:14b" for _, model in seen_judge_headers)
    finally:
        for s in (w_srv, j_srv):
            s.shutdown()
            s.server_close()
