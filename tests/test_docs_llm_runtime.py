"""Tests for G-1b: local-model & reliability runtime for ``arch-indexer docs generate``."""

from __future__ import annotations

import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from arch_indexer import cli
from arch_indexer.docs_llm import (
    DEFAULT_TIMEOUT_S,
    LOCAL_TIMEOUT_S,
    LLMConfig,
    LLMConfigError,
    LLMRequestError,
    LLMStats,
    call_llm,
    resolve_llm_config,
)
from arch_indexer.docs_runner import _build_packet_prompt


def _mock_server(handler_fn: Any) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            status, payload, hdrs = handler_fn({"path": self.path, "body": body})
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (hdrs or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://{srv.server_address[0]}:{srv.server_address[1]}"


def _sample_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for name, fn in (("app.py", "greet"), ("util.py", "helper")):
        (repo / name).write_text(f"def {fn}(x: str) -> str:\n    return x\n", encoding="utf-8")


def _ok_reply(prompt: str) -> str:
    if "descriptions.json" in prompt:
        ids = json.loads((re.search(r"ENTRY_IDS:\s*(\[[^\n]+\])", prompt) or ["", "[]"])[1])
        return json.dumps(
            {
                "entries": {
                    eid: {
                        "summary": "Module handles sample logic.",
                        "details": "Provides sample helper.",
                        "status": "fresh",
                        "citations": ["app.py:1"],
                    }
                    for eid in ids
                }
            }
        )
    pkt = (re.search(r"packet_id:\s*(\S+)", prompt) or ["", "pkt-1"])[1]
    doc = (re.search(r"target_doc:\s*(\S+)", prompt) or ["", "DESIGN.md"])[1]
    secs = json.loads((re.search(r"section_ids:\s*(\[[^\n]+\])", prompt) or ["", "[]"])[1])
    body = [f"---\npacket_id: {pkt}\ntarget_doc: {doc}\nsection_ids: {json.dumps(secs)}\n---\n"]
    for i, s in enumerate(secs, 1):
        body.append(
            f"<!-- SECTION:{s}:START -->\nThe `greet` function runs [^{i}].\n"
            f"<!-- SECTION:{s}:END -->\n"
        )
    return "\n".join(body + [f"[^{i}]: `app.py:1` — `greet`" for i in range(1, len(secs) + 1)])


def test_timeout_defaults_and_http_timeout() -> None:
    assert (
        resolve_llm_config(
            provider="openai", api_key="k", base_url="https://api.example.com/v1"
        ).timeout_s
        == DEFAULT_TIMEOUT_S
    )
    assert (
        resolve_llm_config(provider="openai", base_url="http://localhost:11434/v1").timeout_s
        == LOCAL_TIMEOUT_S
    )
    assert (
        resolve_llm_config(
            provider="openai", base_url="http://127.0.0.1:8080/v1", timeout_s=45
        ).timeout_s
        == 45.0
    )

    srv, base = _mock_server(
        lambda _r: (
            (time.sleep(0.25), {"choices": [{"message": {"content": "x"}}]}, {})[1:]
            if False
            else (200, (time.sleep(0.25), {"choices": [{"message": {"content": "x"}}]})[1], {})
        )
    )
    try:
        with pytest.raises(LLMRequestError):
            call_llm(
                LLMConfig(provider="openai", model="m", base_url=base, timeout_s=0.05),
                system="",
                prompt="hi",
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_retry_backoff_on_429_and_5xx(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("arch_indexer.docs_llm.time.sleep", sleeps.append)
    calls = 0

    def _flaky(_req: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return 429, {"error": "rate limit"}, {"Retry-After": "0.25"}
        if calls == 2:
            return 503, {"error": "unavailable"}, {}
        return (
            200,
            {
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            },
            {},
        )

    srv, base = _mock_server(_flaky)
    try:
        stats = LLMStats()
        assert (
            call_llm(
                LLMConfig(provider="openai", model="m", base_url=base, retry_backoff_s=0.1),
                system="",
                prompt="hi",
                stats=stats,
            )
            == "ok"
        )
        assert stats.to_dict() == {
            "requests": 1,
            "retries": 2,
            "prompt_tokens": 12,
            "completion_tokens": 8,
            "total_tokens": 20,
        }
        assert sleeps == [0.25, 0.2]
    finally:
        srv.shutdown()
        srv.server_close()


def test_local_one_worker_default_and_summary(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    _sample_repo(repo)
    active = max_active = 0
    lock = threading.Lock()

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.02)
        prompt = "\n".join(str(m.get("content", "")) for m in req["body"].get("messages", []))
        with lock:
            active -= 1
        return (
            200,
            {
                "choices": [{"message": {"content": _ok_reply(prompt)}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
            {},
        )

    srv, base = _mock_server(_handle)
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
                "local-qwen",
                "--base-url",
                f"{base}/v1",
            ]
        )
    finally:
        srv.shutdown()
        srv.server_close()

    assert rc == 0 and max_active == 1
    summary = json.loads(
        next(cache_dir.rglob("docs-generate-summary.json")).read_text(encoding="utf-8")
    )
    assert summary["max_workers"] == 1 and summary["timeout_s"] == 600.0
    assert summary["total_tokens"] == summary["requests"] * 15


def test_context_budget_truncation() -> None:
    pkt = {
        "packet_id": "pkt-big",
        "target_doc": "DESIGN.md",
        "section_ids": ["design-sec2"],
        "source_excerpts": [
            {"file": "app.py", "line": 1, "snippet": "x" * 2000} for _ in range(10)
        ],
        "writing_context": {"symbols": ["greet"]},
    }
    assert len(_build_packet_prompt(pkt)) > 350 * 4
    trimmed = _build_packet_prompt(pkt, context_budget=350)
    assert len(trimmed) <= 350 * 4 and "packet_id: pkt-big" in trimmed


def test_resume_after_crash(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo_resume", tmp_path / "cache_resume"
    _sample_repo(repo)
    fail_second, seen_run2, pkt_calls = True, [], 0

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        nonlocal pkt_calls
        prompt = "\n".join(str(m.get("content", "")) for m in req["body"].get("messages", []))
        if "descriptions.json" in prompt:
            return 200, {"choices": [{"message": {"content": _ok_reply(prompt)}}]}, {}
        pkt = (re.search(r"packet_id:\s*(\S+)", prompt) or ["", "pkt-1"])[1]
        if fail_second:
            pkt_calls += 1
            if pkt_calls == 2:
                return 400, {"error": "simulated crash"}, {}
        else:
            seen_run2.append(pkt)
        return 200, {"choices": [{"message": {"content": _ok_reply(prompt)}}]}, {}

    srv, base = _mock_server(_handle)
    try:
        args = [
            "docs",
            "generate",
            str(repo),
            "--offline",
            "--cache-dir",
            str(cache_dir),
            "--provider",
            "openai",
            "--model",
            "m",
            "--base-url",
            f"{base}/v1",
            "--resume",
        ]
        assert cli.main(args) == 1
        fail_second = False
        assert cli.main(args) == 0
    finally:
        srv.shutdown()
        srv.server_close()

    ckpt = json.loads(
        next(cache_dir.rglob("docs-generate-checkpoint.json")).read_text(encoding="utf-8")
    )
    assert len(ckpt["completed_packets"]) >= 2 and ckpt["completed_packets"][0] not in seen_run2


def test_timeout_s_rejects_nonfinite_and_nonpositive() -> None:
    parser = cli.build_parser()
    for bad in ("nan", "inf", "-inf", "0", "-5"):
        with pytest.raises(SystemExit):
            parser.parse_args(["docs", "generate", ".", "--timeout-s", bad])

    for bad_num in (float("nan"), float("inf"), float("-inf"), 0, -1.5, True):
        with pytest.raises(LLMConfigError):
            resolve_llm_config(
                provider="openai", base_url="http://127.0.0.1:8080/v1", timeout_s=bad_num
            )
        with pytest.raises(LLMConfigError):
            LLMConfig(
                provider="openai", model="m", base_url="http://127.0.0.1:8080/v1", timeout_s=bad_num
            )


def test_repair_prompt_trims_excerpts_before_writing_context() -> None:
    pkt = {
        "packet_id": "pkt-repair",
        "target_doc": "DESIGN.md",
        "section_ids": ["design-sec2"],
        "source_excerpts": [
            {"file": "app.py", "line": i, "snippet": "x" * 1500} for i in range(1, 8)
        ],
        "writing_context": {"symbols": ["greet", "helper"]},
    }
    budget = 650
    repaired = _build_packet_prompt(
        pkt,
        errors=["FACT-01 (DESIGN.md:3): unknown symbol `bogus`"],
        draft="The `bogus` helper runs.",
        context_budget=budget,
    )
    assert len(repaired) <= budget * 4
    assert "WRITING CONTEXT:" in repaired
    assert '"greet"' in repaired
    assert '"helper"' in repaired
    assert "[truncated to context_budget]" not in repaired


def test_describe_resume_persists_entries_before_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, cache_dir = tmp_path / "repo_desc_resume", tmp_path / "cache_desc_resume"
    _sample_repo(repo)
    desc_path = repo / "docs" / "arch" / "descriptions.json"
    desc_path.parent.mkdir(parents=True, exist_ok=True)
    desc_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "writer_model": "old",
                "entries": {
                    "mod:a": {
                        "summary": "STALE A",
                        "details": "STALE",
                        "status": "fresh",
                        "citations": ["app.py:1"],
                    },
                    "mod:b": {
                        "summary": "STALE B",
                        "details": "STALE",
                        "status": "fresh",
                        "citations": ["util.py:1"],
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    def _fake_describe_plan(_repo: Path, *, out_path: Path, **_kwargs: Any) -> int:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(
                {
                    "packets": [
                        {"packet_id": "desc-1", "targets": [{"id": "mod:a"}]},
                        {"packet_id": "desc-2", "targets": [{"id": "mod:b"}]},
                    ]
                }
            ),
            encoding="utf-8",
        )
        return 0

    monkeypatch.setattr("arch_indexer.docs_runner.run_describe_plan", _fake_describe_plan)
    monkeypatch.setattr("arch_indexer.docs_runner.run_describe_check", lambda *_a, **_kw: 0)

    fail_second = True
    seen_describe_run2: list[list[str]] = []

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        prompt = "\n".join(str(m.get("content", "")) for m in req["body"].get("messages", []))
        if "descriptions.json" in prompt:
            ids = json.loads((re.search(r"ENTRY_IDS:\s*(\[[^\n]+\])", prompt) or ["", "[]"])[1])
            if fail_second and ids == ["mod:b"]:
                return 400, {"error": "simulated describe crash"}, {}
            if not fail_second:
                seen_describe_run2.append(ids)
            return (
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "entries": {
                                            eid: {
                                                "summary": f"FRESH {eid}",
                                                "details": "Updated.",
                                                "status": "fresh",
                                                "citations": ["app.py:1"],
                                            }
                                            for eid in ids
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
                {},
            )
        return 200, {"choices": [{"message": {"content": _ok_reply(prompt)}}]}, {}

    srv, base = _mock_server(_handle)
    try:
        args = [
            "docs",
            "generate",
            str(repo),
            "--offline",
            "--cache-dir",
            str(cache_dir),
            "--provider",
            "openai",
            "--model",
            "m",
            "--base-url",
            f"{base}/v1",
            "--resume",
        ]
        assert cli.main(args) == 1
        mid_desc = json.loads(desc_path.read_text(encoding="utf-8"))
        assert mid_desc["entries"]["mod:a"]["summary"] == "FRESH mod:a"
        fail_second = False
        assert cli.main(args) == 0
    finally:
        srv.shutdown()
        srv.server_close()

    final_desc = json.loads(desc_path.read_text(encoding="utf-8"))
    assert final_desc["entries"]["mod:a"]["summary"] == "FRESH mod:a"
    assert final_desc["entries"]["mod:b"]["summary"] == "FRESH mod:b"
    assert seen_describe_run2 == [["mod:b"]]


def test_zero_packets_emits_llm_summary_to_stdout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from arch_indexer.config import RepoCachePaths

    repo, cache_dir = tmp_path / "repo_noop", tmp_path / "cache_noop"
    _sample_repo(repo)
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)

    def _empty_plan(*_args: Any, **_kwargs: Any) -> int:
        cache_paths.work_plan_json.parent.mkdir(parents=True, exist_ok=True)
        cache_paths.work_plan_json.write_text(json.dumps({"packets": []}), encoding="utf-8")
        return 0

    monkeypatch.setattr("arch_indexer.docs_runner.run_plan", _empty_plan)

    def _handle(req: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        prompt = "\n".join(str(m.get("content", "")) for m in req["body"].get("messages", []))
        return (
            200,
            {
                "choices": [{"message": {"content": _ok_reply(prompt)}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
            {},
        )

    srv, base = _mock_server(_handle)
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
                "local-qwen",
                "--base-url",
                f"{base}/v1",
            ]
        )
        stdout_lines = capsys.readouterr().out.strip().splitlines()
    finally:
        srv.shutdown()
        srv.server_close()

    assert rc == 0
    summary_file = json.loads(
        (cache_paths.repo_cache_dir / "docs-generate-summary.json").read_text(encoding="utf-8")
    )
    assert stdout_lines
    assert json.loads(stdout_lines[-1]) == {"llm_summary": summary_file}
