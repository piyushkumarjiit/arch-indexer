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
