"""One-step documentation generation pipeline (``arch-indexer docs generate``)."""

from __future__ import annotations

import io
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TextIO

from arch_indexer.assembler import assemble
from arch_indexer.checks.citations import run_check_citations
from arch_indexer.checks.mermaid import run_check_mermaid
from arch_indexer.checks.style import run_check_style
from arch_indexer.config import DEFAULT_DOCS_DIR, RepoCachePaths
from arch_indexer.describe import run_describe_check, run_describe_plan
from arch_indexer.docs_llm import (
    LLMConfig,
    LLMConfigError,
    LLMRequestError,
    call_llm,
    resolve_llm_config,
)
from arch_indexer.indexer import run_index
from arch_indexer.planner import run_plan

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DELTA_DETECTED = 2
_FENCE_RE = re.compile(r"^```[a-zA-Z0-9_-]*\n(.*?)\n```\s*$", re.DOTALL)
_DESCRIBE_SYSTEM = (
    "Write concise plain-language architecture descriptions as strict JSON. "
    "Cite only verified file:line locations from the packet targets."
)
_PACKET_SYSTEM = (
    "Write accurate technical architecture docs in Markdown using exact YAML front-matter and "
    "<!-- SECTION:<id>:START/END --> markers. Use only writing_context symbols and real "
    "file:line citations with [^n] footnotes."
)


def _strip_code_fence(text: str) -> str:
    stripped = text.strip()
    match = _FENCE_RE.match(stripped)
    return (match.group(1).strip() if match else stripped) + "\n"


def _parse_json_object(text: str) -> dict[str, Any]:
    data = json.loads(_strip_code_fence(text).strip())
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object from LLM")
    return data


def _run_describe_stage(
    repo_path: Path,
    *,
    config: LLMConfig,
    docs_dir: str,
    cache_dir: str | Path | None,
    max_workers: int,
    max_retries: int,
    stderr: TextIO,
) -> int:
    cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir)
    plan_path = cache_paths.repo_cache_dir / "describe-plan.json"
    rc = run_describe_plan(
        repo_path,
        docs_dir=docs_dir,
        cache_dir=cache_dir,
        out_path=plan_path,
        out=io.StringIO(),
        err=stderr,
    )
    if rc != 0:
        return rc
    packets: list[dict[str, Any]] = list(
        json.loads(plan_path.read_text(encoding="utf-8")).get("packets") or []
    )
    if not packets:
        return 0

    docs_root = Path(docs_dir) if Path(docs_dir).is_absolute() else repo_path / docs_dir
    desc_path = docs_root / "arch" / "descriptions.json"
    desc_data: dict[str, Any] = {
        "schema_version": "1.0",
        "writer_model": config.model,
        "entries": {},
    }
    if desc_path.is_file():
        try:
            existing = json.loads(desc_path.read_text(encoding="utf-8"))
            if isinstance(existing, dict) and isinstance(existing.get("entries"), dict):
                desc_data["entries"] = dict(existing["entries"])
        except (OSError, ValueError):
            pass

    def _describe_packet(pkt: dict[str, Any]) -> dict[str, Any]:
        targets = pkt.get("targets") or []
        entry_ids = [str(t.get("id", "")) for t in targets if t.get("id")]
        prompt = (
            f"Generate descriptions.json entries.\nENTRY_IDS: {json.dumps(entry_ids)}\n"
            f"TARGETS:\n{json.dumps(targets, indent=2)}\n"
            'Return JSON: {"entries": {"<id>": {"summary": "...", "details": "...", '
            '"status": "fresh", "citations": ["file:line"]}}}'
        )
        parsed = _parse_json_object(call_llm(config, system=_DESCRIBE_SYSTEM, prompt=prompt))
        entries = parsed.get("entries")
        return entries if isinstance(entries, dict) else parsed

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for entries in pool.map(_describe_packet, packets):
            desc_data["entries"].update(entries)

    desc_path.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(max_retries + 1):
        desc_path.write_text(
            json.dumps(desc_data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        chk_out = io.StringIO()
        chk_rc = run_describe_check(
            repo_path,
            input_path=desc_path,
            docs_dir=docs_dir,
            output_format="json",
            cache_dir=cache_dir,
            out=chk_out,
            err=stderr,
        )
        if chk_rc == 0:
            return 0
        if chk_rc != 3 or attempt >= max_retries:
            stderr.write(f"Description validation failed:\n{chk_out.getvalue()}\n")
            return chk_rc
        repair_prompt = (
            'Fix these descriptions.json errors and return {"entries": {...}}.\n'
            f"ERRORS:\n{chk_out.getvalue()}\n"
            f"ENTRIES:\n{json.dumps(desc_data['entries'], indent=2)}\n"
        )
        repaired = _parse_json_object(
            call_llm(config, system=_DESCRIBE_SYSTEM, prompt=repair_prompt)
        )
        if isinstance(repaired.get("entries"), dict):
            desc_data["entries"] = repaired["entries"]
    return 3


def _build_packet_prompt(
    pkt: dict[str, Any], errors: list[str] | None = None, draft: str = ""
) -> str:
    header = (
        f"packet_id: {pkt.get('packet_id', '')}\n"
        f"target_doc: {Path(str(pkt.get('target_doc', 'DESIGN.md'))).name}\n"
        f"section_ids: {json.dumps([str(s) for s in (pkt.get('section_ids') or [])])}\n"
    )
    if errors:
        return (
            f"Repair this draft packet to fix all validation gate errors.\n{header}\n"
            "GATE ERRORS:\n" + "\n".join(f"- {e}" for e in errors) + "\n\n"
            f"CURRENT DRAFT:\n{draft}\n\n"
            f"WRITING CONTEXT:\n{json.dumps(pkt.get('writing_context') or {}, indent=2)}\n"
        )
    ctx = {
        k: pkt.get(k) or ([] if k != "writing_context" and k != "verified_descriptions" else {})
        for k in (
            "assigned_modules",
            "cited_files",
            "pre_rendered_diagram_ids",
            "verified_descriptions",
            "writing_context",
        )
    }
    return (
        f"Write DraftPacket Markdown.\n{header}\n"
        "Include YAML front-matter, <!-- SECTION:<id>:START/END --> blocks, "
        "and [^n]: `file_path:line` — `symbol` footnotes.\n\n"
        f"PACKET DATA:\n{json.dumps(ctx, indent=2)}\n"
    )


def _collect_gate_errors(
    repo_path: Path, *, docs_dir: str, cache_dir: str | Path | None, assemble_err: str
) -> dict[str, list[str]]:
    by_doc: dict[str, list[str]] = {}
    for line in assemble_err.strip().splitlines():
        if "Invalid draft" in line or "Error:" in line:
            by_doc.setdefault("*", []).append(line.strip())

    runners = (
        (
            lambda o: run_check_citations(
                repo_path,
                docs_dir=docs_dir,
                output_format="json",
                cache_dir=cache_dir,
                out=o,
                err=io.StringIO(),
                require_complete=True,
                report_missing_docs=False,
            ),
            "CITATION",
            "errors",
        ),
        (
            lambda o: run_check_mermaid(
                repo_path,
                docs_dir=docs_dir,
                output_format="json",
                cache_dir=cache_dir,
                out=o,
                err=io.StringIO(),
                report_missing_docs=False,
            ),
            "MERMAID",
            "errors",
        ),
        (
            lambda o: run_check_style(
                repo_path,
                docs_dir=docs_dir,
                output_format="json",
                cache_dir=cache_dir,
                out=o,
                err=io.StringIO(),
                report_missing_docs=False,
            ),
            "STYLE",
            "findings",
        ),
    )
    for runner, label, key in runners:
        buf = io.StringIO()
        if runner(buf) == 0:
            continue
        try:
            payload = json.loads(buf.getvalue() or "{}")
        except ValueError:
            continue
        failing_style_rules: set[tuple[str, str]] | None = None
        if label == "STYLE":
            failing_style_rules = {
                (Path(str(r.get("document") or "")).name, str(r.get("rule_id") or ""))
                for r in (payload.get("rates") or [])
                if isinstance(r, dict) and r.get("status") == "fail"
            }
        for item in payload.get(key) or []:
            if not isinstance(item, dict):
                continue
            doc = Path(str(item.get("document") or item.get("file") or "")).name or "*"
            rule = str(item.get("rule_id") or item.get("code") or label)
            if failing_style_rules is not None and (doc, rule) not in failing_style_rules:
                continue
            loc = f":{item['line']}" if item.get("line") else ""
            by_doc.setdefault(doc, []).append(f"{rule} ({doc}{loc}): {item.get('message') or item}")
    return by_doc


def run_docs_generate(
    repo: str | Path,
    *,
    docs_dir: str = DEFAULT_DOCS_DIR,
    cache_dir: str | Path | None = None,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    offline: bool = False,
    max_workers: int = 4,
    max_retries: int = 2,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Run ``index -> describe -> plan -> parallel writes -> assemble -> gate-repair``."""
    stdout, stderr = (out or sys.stdout), (err or sys.stderr)
    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        stderr.write(f"Error: Target repository does not exist: {repo_path}\n")
        return EXIT_ERROR
    try:
        config = resolve_llm_config(provider=provider, model=model, base_url=base_url)
    except LLMConfigError as exc:
        stderr.write(f"Error: {exc}\n")
        return EXIT_ERROR

    idx_rc = run_index(repo_path, offline=offline, docs_dir=docs_dir, cache_dir=cache_dir)
    if idx_rc not in (EXIT_OK, EXIT_DELTA_DETECTED):
        return idx_rc
    try:
        desc_rc = _run_describe_stage(
            repo_path,
            config=config,
            docs_dir=docs_dir,
            cache_dir=cache_dir,
            max_workers=max_workers,
            max_retries=max_retries,
            stderr=stderr,
        )
    except (LLMRequestError, ValueError) as exc:
        stderr.write(f"Error during describe stage: {exc}\n")
        return EXIT_ERROR
    if desc_rc != 0:
        return desc_rc

    plan_rc = run_plan(repo_path, cache_dir=cache_dir, out=io.StringIO(), err=stderr)
    if plan_rc != 0:
        return plan_rc

    cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir)
    packets: list[dict[str, Any]] = list(
        json.loads(cache_paths.work_plan_json.read_text(encoding="utf-8")).get("packets") or []
    )
    if not packets:
        return EXIT_OK

    drafts_dir = repo_path / ".arch-indexer-drafts"
    drafts_dir.mkdir(parents=True, exist_ok=True)
    for stale in drafts_dir.glob("*.md"):
        stale.unlink()

    def _write_packet(pkt: dict[str, Any], errors: list[str] | None = None) -> None:
        draft_path = drafts_dir / f"{pkt['packet_id']}.md"
        existing = (
            draft_path.read_text(encoding="utf-8") if (errors and draft_path.is_file()) else ""
        )
        prompt = _build_packet_prompt(pkt, errors=errors, draft=existing)
        draft_path.write_text(
            _strip_code_fence(call_llm(config, system=_PACKET_SYSTEM, prompt=prompt)),
            encoding="utf-8",
        )

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            list(pool.map(_write_packet, packets))
    except LLMRequestError as exc:
        stderr.write(f"Error generating draft packets: {exc}\n")
        return EXIT_ERROR

    for attempt in range(max_retries + 1):
        asm_out, asm_err = io.StringIO(), io.StringIO()
        asm_rc = assemble(
            repo_path,
            drafts_dir=drafts_dir,
            docs_dir=docs_dir,
            cache_dir=cache_dir,
            style_gate="error",
            out=asm_out,
            err=asm_err,
        )
        if asm_rc == 0:
            stdout.write(asm_out.getvalue())
            return EXIT_OK
        if asm_rc != 3 or attempt >= max_retries:
            stderr.write(asm_err.getvalue())
            return asm_rc

        errors_by_doc = _collect_gate_errors(
            repo_path, docs_dir=docs_dir, cache_dir=cache_dir, assemble_err=asm_err.getvalue()
        )
        global_errs = errors_by_doc.get("*", [])
        to_repair = [
            (pkt, errors_by_doc.get(Path(str(pkt.get("target_doc", ""))).name, []) + global_errs)
            for pkt in packets
        ]
        to_repair = [(p, e) for p, e in to_repair if e] or [
            (p, [asm_err.getvalue().strip() or "Gate check failed"]) for p in packets
        ]
        try:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                list(pool.map(lambda item: _write_packet(item[0], item[1]), to_repair))
        except LLMRequestError as exc:
            stderr.write(f"Error repairing draft packets: {exc}\n")
            return EXIT_ERROR
    return 3
