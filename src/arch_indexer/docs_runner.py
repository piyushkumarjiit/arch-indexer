"""One-step documentation generation pipeline (``arch-indexer docs generate``)."""

from __future__ import annotations

import io
import json
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TextIO

from arch_indexer.assembler import assemble
from arch_indexer.checks.citations import run_check_citations
from arch_indexer.checks.claims import (
    JudgeWriterConflictError,
    _resolve_family,
    run_verify_claims_gate,
    run_verify_claims_plan,
)
from arch_indexer.checks.mermaid import run_check_mermaid
from arch_indexer.checks.style import run_check_style
from arch_indexer.config import DEFAULT_DOCS_DIR, RepoCachePaths
from arch_indexer.describe import run_describe_check, run_describe_plan
from arch_indexer.docs_llm import (
    LLMConfig,
    LLMConfigError,
    LLMRequestError,
    LLMStats,
    call_llm,
    is_localhost_url,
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
    "<!-- SECTION:<id>:START/END --> markers. Do not emit <!-- AUTO-DIAGRAM:... --> markers or "
    "Mermaid code blocks; diagram slots are owned and injected by the canonical document. "
    "Follow check-style rules (active voice, present tense, concise sentences) and cite only "
    "real file:line locations from source_excerpts with [^n] footnotes."
)
_JUDGE_SYSTEM = (
    "Verify each documentation claim against its cited source span and context hints. "
    'Return strict JSON: {"key": "...", "verdict": '
    '"supported|partial|contradicted|bad-citation|unprovable", '
    '"evidence": "...", "note": "..."}.'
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


def _load_checkpoint(path: Path) -> dict[str, Any]:
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "completed_describe": list(data.get("completed_describe") or []),
                    "completed_packets": list(data.get("completed_packets") or []),
                }
        except (OSError, ValueError):
            pass
    return {"completed_describe": [], "completed_packets": []}


def _write_json_atomic(path: Path, data: Any, *, ensure_ascii: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=ensure_ascii) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)


def _run_describe_stage(
    repo_path: Path,
    *,
    config: LLMConfig,
    docs_dir: str,
    cache_dir: str | Path | None,
    max_workers: int,
    max_retries: int,
    stderr: TextIO,
    stats: LLMStats,
    checkpoint: dict[str, Any],
    checkpoint_path: Path,
    checkpoint_lock: threading.Lock,
    resume: bool,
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

    def _describe_packet(pkt: dict[str, Any]) -> None:
        pkt_id = str(pkt.get("packet_id") or "")
        targets = pkt.get("targets") or []
        entry_ids = [str(t.get("id", "")) for t in targets if t.get("id")]
        if resume and pkt_id:
            with checkpoint_lock:
                already_done = pkt_id in checkpoint["completed_describe"] and all(
                    eid in desc_data["entries"] for eid in entry_ids
                )
            if already_done:
                return
        prompt = (
            f"Generate descriptions.json entries.\nENTRY_IDS: {json.dumps(entry_ids)}\n"
            f"TARGETS:\n{json.dumps(targets, indent=2)}\n"
            'Return JSON: {"entries": {"<id>": {"summary": "...", "details": "...", '
            '"status": "fresh", "citations": ["file:line"]}}}'
        )
        parsed = _parse_json_object(
            call_llm(config, system=_DESCRIBE_SYSTEM, prompt=prompt, stats=stats)
        )
        entries = parsed.get("entries")
        result = entries if isinstance(entries, dict) else parsed
        with checkpoint_lock:
            desc_data["entries"].update(result)
            _write_json_atomic(desc_path, desc_data, ensure_ascii=False)
            if pkt_id:
                if pkt_id not in checkpoint["completed_describe"]:
                    checkpoint["completed_describe"].append(pkt_id)
                _write_json_atomic(checkpoint_path, checkpoint)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(_describe_packet, packets))

    for attempt in range(max_retries + 1):
        _write_json_atomic(desc_path, desc_data, ensure_ascii=False)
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
            call_llm(config, system=_DESCRIBE_SYSTEM, prompt=repair_prompt, stats=stats)
        )
        if isinstance(repaired.get("entries"), dict):
            desc_data["entries"] = repaired["entries"]
    return 3


def _build_packet_prompt(
    pkt: dict[str, Any],
    errors: list[str] | None = None,
    draft: str = "",
    context_budget: int | None = None,
) -> str:
    packet_id = pkt.get("packet_id", "")
    target_doc = Path(str(pkt.get("target_doc", "DESIGN.md"))).name
    section_ids = [str(s) for s in (pkt.get("section_ids") or [])]
    diagram_ids = [str(d) for d in (pkt.get("pre_rendered_diagram_ids") or [])]
    header = (
        f"packet_id: {packet_id}\n"
        f"target_doc: {target_doc}\n"
        f"section_ids: {json.dumps(section_ids)}\n"
    )
    schema_rules = (
        "SCHEMA & CHECK-STYLE RULES:\n"
        "- Start with exact YAML front-matter:\n"
        "  ---\n"
        f"  packet_id: {packet_id}\n"
        f"  target_doc: {target_doc}\n"
        f"  section_ids: {json.dumps(section_ids)}\n"
        "  ---\n"
        "- Wrap each section in <!-- SECTION:<id>:START --> ... <!-- SECTION:<id>:END -->; "
        "no prose outside SECTION markers.\n"
        f"- Do NOT emit <!-- AUTO-DIAGRAM:... --> markers or ```mermaid code blocks "
        f"(pre_rendered_diagram_ids={json.dumps(diagram_ids)} are owned and injected by the "
        "canonical document during assembly).\n"
        "- check-style: active voice (STYLE-05), present tense (STYLE-07), direct verbs "
        "(STYLE-10), no filler/vague qualifiers (STYLE-08) or ambiguous modals (STYLE-09), "
        "<=25 words/sentence descriptive (<=20 procedural), <=6 sentences/paragraph "
        "(<=4 procedural), imperative single-action numbered steps for procedural sections, "
        "and FACT-01 (only backticked symbols present in writing_context.symbols or "
        "source_excerpts).\n"
        "- Ground every claim with [^n] inline and [^n]: `file_path:line` — `symbol` footnotes "
        "using only real file:line spans from source_excerpts.\n"
    )
    if errors:
        excerpts = list(pkt.get("source_excerpts") or [])
        writing_ctx = pkt.get("writing_context") or {}

        def _render_repair(src_excerpts: list[Any]) -> str:
            return (
                f"Repair this draft packet to fix all validation gate errors.\n{header}\n"
                f"{schema_rules}\n"
                "GATE ERRORS:\n" + "\n".join(f"- {e}" for e in errors) + "\n\n"
                f"CURRENT DRAFT:\n{draft}\n\n"
                f"SOURCE EXCERPTS:\n{json.dumps(src_excerpts, indent=2)}\n\n"
                f"WRITING CONTEXT:\n{json.dumps(writing_ctx, indent=2)}\n"
            )

        prompt = _render_repair(excerpts)
        if context_budget is not None:
            while excerpts and len(prompt) > context_budget * 4:
                excerpts.pop()
                prompt = _render_repair(excerpts)
    else:
        ctx = {
            k: pkt.get(k) or ({} if k in ("writing_context", "verified_descriptions") else [])
            for k in (
                "assigned_modules",
                "cited_files",
                "pre_rendered_diagram_ids",
                "source_excerpts",
                "verified_descriptions",
                "writing_context",
            )
        }

        def _render_ctx(data: dict[str, Any]) -> str:
            return (
                f"Write DraftPacket Markdown.\n{header}\n{schema_rules}\n"
                f"PACKET DATA:\n{json.dumps(data, indent=2)}\n"
            )

        prompt = _render_ctx(ctx)
        if context_budget is not None and len(prompt) > context_budget * 4:
            trimmed = dict(ctx)
            for key in ("source_excerpts", "verified_descriptions", "assigned_modules"):
                if isinstance(trimmed[key], list):
                    while trimmed[key] and len(_render_ctx(trimmed)) > context_budget * 4:
                        trimmed[key] = trimmed[key][:-1]
                elif (
                    isinstance(trimmed[key], dict)
                    and len(_render_ctx(trimmed)) > context_budget * 4
                ):
                    trimmed[key] = {}
            prompt = _render_ctx(trimmed)
    if context_budget is None or len(prompt) <= context_budget * 4:
        return prompt
    char_budget = context_budget * 4
    marker = "\n... [truncated to context_budget]\n"
    return (
        prompt[:char_budget]
        if char_budget <= len(marker)
        else prompt[: char_budget - len(marker)] + marker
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


def _validate_cross_family_judge(writer_model: str, judge_model: str) -> None:
    """Fail fast when writer and judge share a model family (mirrors claims.gate_claims)."""
    w_family = _resolve_family(writer_model, None, role="writer")
    j_family = _resolve_family(judge_model, None, role="judge")
    if j_family == w_family:
        raise JudgeWriterConflictError(
            f"Refusing gate: judge_model ({judge_model!r}, family {j_family!r}) "
            f"must differ in family from writer_model ({writer_model!r}, family {w_family!r})"
        )


def _run_verify_claims_stage(
    repo_path: Path,
    *,
    writer_model: str,
    judge_config: LLMConfig,
    docs_dir: str,
    cache_dir: str | Path | None,
    max_workers: int | None,
    stdout: TextIO,
    stderr: TextIO,
    judge_stats: LLMStats,
) -> tuple[int, dict[str, Any] | None]:
    """Run ``verify-claims plan -> LLM judge -> verify-claims gate``."""
    cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir)
    plan_path = cache_paths.repo_cache_dir / "claims-plan.json"
    verdicts_path = cache_paths.repo_cache_dir / "claims-verdicts.jsonl"
    rc = run_verify_claims_plan(
        repo_path,
        docs_dir=docs_dir,
        cache_dir=cache_dir,
        out_path=plan_path,
        out=io.StringIO(),
        err=stderr,
    )
    if rc != 0:
        return rc, None
    claims = list(json.loads(plan_path.read_text(encoding="utf-8")).get("claims") or [])
    workers = (
        max_workers
        if max_workers is not None
        else (1 if is_localhost_url(judge_config.base_url) else 4)
    )

    def _judge(claim: dict[str, Any]) -> dict[str, str]:
        key = str(claim["key"])
        prompt = (
            f"Verify claim {key}.\nCLAIM:\n{json.dumps(claim, indent=2, ensure_ascii=False)}\n"
            'Return JSON: {"key": "...", '
            '"verdict": "supported|partial|contradicted|bad-citation|unprovable", '
            '"evidence": "...", "note": "..."}.'
        )
        parsed = _parse_json_object(
            call_llm(judge_config, system=_JUDGE_SYSTEM, prompt=prompt, stats=judge_stats)
        )
        return {
            "key": key,
            "verdict": str(parsed.get("verdict") or "").strip().lower(),
            "judge_model": judge_config.model,
            "evidence": str(parsed.get("evidence") or ""),
            "note": str(parsed.get("note") or ""),
        }

    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(_judge, claims)) if claims else []
    verdicts_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = verdicts_path.with_suffix(".tmp")
    tmp.write_text(
        "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )
    tmp.replace(verdicts_path)

    gate_out = io.StringIO()
    gate_rc = run_verify_claims_gate(
        repo_path,
        verdicts=[verdicts_path],
        writer_model=writer_model,
        judge_model=judge_config.model,
        plan_path=plan_path,
        docs_dir=docs_dir,
        cache_dir=cache_dir,
        output_format="json",
        out=gate_out,
        err=stderr,
    )
    payload = json.loads(gate_out.getvalue()) if gate_out.getvalue().strip() else None
    if gate_rc != 0:
        if gate_rc == 3 and payload:
            stderr.write(f"verify-claims gate FAILED: {payload.get('reason') or 'gate failed'}\n")
        return gate_rc, payload
    stdout.write(
        f"verify-claims gate: PASS ({payload.get('total_claims', 0) if payload else 0} claims)\n"
    )
    return EXIT_OK, payload


def run_docs_generate(
    repo: str | Path,
    *,
    docs_dir: str = DEFAULT_DOCS_DIR,
    cache_dir: str | Path | None = None,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    offline: bool = False,
    max_workers: int | None = None,
    max_retries: int = 2,
    timeout_s: float | None = None,
    context_budget: int | None = None,
    resume: bool = False,
    verify_claims: bool = False,
    judge_provider: str | None = None,
    judge_model: str | None = None,
    judge_base_url: str | None = None,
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
        config = resolve_llm_config(
            provider=provider, model=model, base_url=base_url, timeout_s=timeout_s
        )
        judge_config: LLMConfig | None = None
        if verify_claims:
            judge_config = resolve_llm_config(
                provider=judge_provider,
                model=judge_model,
                base_url=judge_base_url,
                timeout_s=timeout_s,
            )
            _validate_cross_family_judge(config.model, judge_config.model)
    except (LLMConfigError, ValueError) as exc:
        stderr.write(f"Error: {exc}\n")
        return EXIT_ERROR

    effective_workers = (
        max_workers if max_workers is not None else (1 if is_localhost_url(config.base_url) else 4)
    )
    stats = LLMStats()
    judge_stats = LLMStats()
    cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir)
    cache_paths.repo_cache_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_path = cache_paths.repo_cache_dir / "docs-generate-checkpoint.json"
    summary_path = cache_paths.repo_cache_dir / "docs-generate-summary.json"
    checkpoint_lock = threading.Lock()
    if not resume and checkpoint_path.exists():
        checkpoint_path.unlink()
    checkpoint = (
        _load_checkpoint(checkpoint_path)
        if resume
        else {"completed_describe": [], "completed_packets": []}
    )

    def _write_summary() -> dict[str, Any]:
        summary = {
            "provider": config.provider,
            "model": config.model,
            "timeout_s": config.timeout_s,
            "max_workers": effective_workers,
            **stats.to_dict(),
        }
        summary_path.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return summary

    idx_rc = run_index(repo_path, offline=offline, docs_dir=docs_dir, cache_dir=cache_dir)
    if idx_rc not in (EXIT_OK, EXIT_DELTA_DETECTED):
        return idx_rc
    try:
        desc_rc = _run_describe_stage(
            repo_path,
            config=config,
            docs_dir=docs_dir,
            cache_dir=cache_dir,
            max_workers=effective_workers,
            max_retries=max_retries,
            stderr=stderr,
            stats=stats,
            checkpoint=checkpoint,
            checkpoint_path=checkpoint_path,
            checkpoint_lock=checkpoint_lock,
            resume=resume,
        )
    except (LLMRequestError, ValueError) as exc:
        _write_summary()
        stderr.write(f"Error during describe stage: {exc}\n")
        return EXIT_ERROR
    if desc_rc != 0:
        _write_summary()
        return desc_rc

    plan_rc = run_plan(repo_path, cache_dir=cache_dir, out=io.StringIO(), err=stderr)
    if plan_rc != 0:
        _write_summary()
        return plan_rc

    packets: list[dict[str, Any]] = list(
        json.loads(cache_paths.work_plan_json.read_text(encoding="utf-8")).get("packets") or []
    )
    if not packets:
        summary = _write_summary()
        stdout.write(json.dumps({"llm_summary": summary}, sort_keys=True) + "\n")
        return EXIT_OK

    drafts_dir = cache_paths.repo_cache_dir / "drafts"
    drafts_dir.mkdir(parents=True, exist_ok=True)
    if not resume:
        for stale in drafts_dir.glob("*.md"):
            stale.unlink()

    def _write_packet(pkt: dict[str, Any], errors: list[str] | None = None) -> None:
        pkt_id = str(pkt["packet_id"])
        draft_path = drafts_dir / f"{pkt_id}.md"
        if not errors and resume:
            with checkpoint_lock:
                already_done = pkt_id in checkpoint["completed_packets"]
            if already_done and draft_path.is_file():
                return
        existing = (
            draft_path.read_text(encoding="utf-8") if (errors and draft_path.is_file()) else ""
        )
        prompt = _build_packet_prompt(
            pkt, errors=errors, draft=existing, context_budget=context_budget
        )
        tmp_draft = draft_path.with_suffix(".tmp")
        tmp_draft.write_text(
            _strip_code_fence(call_llm(config, system=_PACKET_SYSTEM, prompt=prompt, stats=stats)),
            encoding="utf-8",
        )
        tmp_draft.replace(draft_path)
        with checkpoint_lock:
            if pkt_id not in checkpoint["completed_packets"]:
                checkpoint["completed_packets"].append(pkt_id)
            _write_json_atomic(checkpoint_path, checkpoint)

    try:
        with ThreadPoolExecutor(max_workers=effective_workers) as pool:
            list(pool.map(_write_packet, packets))
    except LLMRequestError as exc:
        _write_summary()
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
            allow_external_drafts=True,
            out=asm_out,
            err=asm_err,
        )
        if asm_rc == 0:
            if judge_config is not None:
                try:
                    vc_rc, vc_payload = _run_verify_claims_stage(
                        repo_path,
                        writer_model=config.model,
                        judge_config=judge_config,
                        docs_dir=docs_dir,
                        cache_dir=cache_dir,
                        max_workers=max_workers,
                        stdout=asm_out,
                        stderr=stderr,
                        judge_stats=judge_stats,
                    )
                except (LLMRequestError, ValueError) as exc:
                    _write_summary()
                    stderr.write(f"Error during verify-claims stage: {exc}\n")
                    return EXIT_ERROR
                if vc_rc != 0:
                    _write_summary()
                    return vc_rc
                summary = _write_summary()
                stdout.write(asm_out.getvalue())
                stdout.write(
                    json.dumps(
                        {
                            "llm_summary": summary,
                            "judge_llm_summary": judge_stats.to_dict(),
                            "verify_claims": vc_payload,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
                return EXIT_OK
            summary = _write_summary()
            stdout.write(asm_out.getvalue())
            stdout.write(json.dumps({"llm_summary": summary}, sort_keys=True) + "\n")
            return EXIT_OK
        if asm_rc != 3 or attempt >= max_retries:
            _write_summary()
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
            with ThreadPoolExecutor(max_workers=effective_workers) as pool:
                list(pool.map(lambda item: _write_packet(item[0], item[1]), to_repair))
        except LLMRequestError as exc:
            _write_summary()
            stderr.write(f"Error repairing draft packets: {exc}\n")
            return EXIT_ERROR
    _write_summary()
    return 3
