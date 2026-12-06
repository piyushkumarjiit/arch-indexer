# SPDX-License-Identifier: FSL-1.1-ALv2
"""Spring @EventListener, async job-ID dispatch, and polyglot HTTP sidecar linking."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

_URL_RE = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9._-]*)(?::\d{1,5})?(/[^\s'\"`]*)?")
_NEW_EXPR_RE = re.compile(r"\bnew\s+([A-Za-z_][\w.]*)")
_HEALTH_HINTS = ("health", "ready", "live", "ping")
_JOB_SUBMIT_METHODS = frozenset(
    {"submit", "enqueue", "dispatch", "scheduleJob", "submitJob", "enqueueJob", "dispatchJob"}
)
_JOB_REG_METHODS = frozenset(
    {"register", "registerHandler", "registerExecutor", "bind", "subscribe"}
)
_JOB_CONST_NAMES = frozenset(
    {"ACTION_ID", "JOB_ID", "JOB_TYPE", "TASK_ID", "TASK_TYPE", "EXECUTOR_ID", "HANDLER_ID"}
)
_JOB_CLASS_SUFFIXES = (
    "JobExecutor",
    "JobHandler",
    "JobWorker",
    "TaskExecutor",
    "TaskHandler",
    "Executor",
    "Worker",
    "Handler",
)
_JOB_HANDLER_METHODS = (
    "execute",
    "handle",
    "run",
    "process",
    "perform",
    "onJob",
    "invoke",
    "accept",
)


def _json_obj(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _json_list(raw: Any) -> list[Any]:
    parsed = _json_obj(raw)
    return parsed if isinstance(parsed, list) else []


def _unquote(text: str | None) -> str | None:
    if not isinstance(text, str):
        return None
    s = text.strip()
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`") else None


def _enclosing_callable(
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]], file_path: str, line: int
) -> Mapping[str, Any] | None:
    best, best_span = None, None
    for sym in symbols_by_file.get(file_path, ()):
        if sym.get("kind") not in ("method", "function"):
            continue
        start, end = int(sym.get("start_line") or 0), int(sym.get("end_line") or 0)
        if start <= line <= end:
            span = (end - start, -start)
            if best_span is None or span < best_span:
                best_span, best = span, sym
    return best


class _RepoFileCache:
    def __init__(self, repo: Path) -> None:
        self._repo, self._lines, self._yaml = repo, {}, {}

    def lines(self, rel_path: str) -> list[str]:
        if rel_path not in self._lines:
            try:
                text = (self._repo / rel_path).read_text(encoding="utf-8", errors="replace")
                self._lines[rel_path] = text.splitlines()
            except OSError:
                self._lines[rel_path] = []
        return self._lines[rel_path]

    def yaml_doc(self, rel_path: str) -> Any:
        if rel_path not in self._yaml:
            text = "\n".join(self.lines(rel_path))
            try:
                self._yaml[rel_path] = yaml.safe_load(text) if text else None
            except yaml.YAMLError:
                self._yaml[rel_path] = None
        return self._yaml[rel_path]


def _call_stmt_range(lines: Sequence[str], start_line: int, max_end_line: int) -> tuple[int, str]:
    limit = min(len(lines), max_end_line, start_line + 8)
    if start_line < 1 or start_line > limit:
        return start_line, ""
    chunk: list[str] = []
    depth = 0
    seen_open = False
    end_ln = start_line
    for ln in range(start_line, limit + 1):
        text = lines[ln - 1]
        chunk.append(text)
        end_ln = ln
        for ch in text:
            if ch == "(":
                depth += 1
                seen_open = True
            elif ch == ")":
                depth -= 1
        if seen_open and depth <= 0:
            break
    return end_ln, "\n".join(chunk)


def _find_local_var_ctor(
    lines: Sequence[str], start_line: int, call_line: int, var_name: str
) -> tuple[int | None, str | None]:
    pat = re.compile(rf"\b{re.escape(var_name)}\s*=\s*new\s+([A-Za-z_][\w.<>]*)")
    for ln in range(min(len(lines), call_line - 1), max(1, start_line) - 1, -1):
        m = pat.search(lines[ln - 1])
        if m:
            return ln, m.group(1).split("<", 1)[0]
    return None, None


def _resolve_event_listener_edges(
    all_fact_rows: Sequence[Mapping[str, Any]],
    entrypoint_rows: Sequence[Mapping[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    file_cache: _RepoFileCache,
) -> list[dict[str, Any]]:
    by_fq: dict[str, list[str]] = {}
    by_simple: dict[str, list[str]] = {}
    for row in entrypoint_rows:
        if row.get("kind") != "event":
            continue
        trig_raw = (row.get("route_or_trigger") or "").strip()
        fq = row.get("symbol_fqname") or ""
        if not trig_raw or not fq:
            continue
        for trig in trig_raw.split(","):
            trig = trig.strip()
            if not trig:
                continue
            by_fq.setdefault(trig, []).append(fq)
            by_simple.setdefault(trig.rsplit(".", 1)[-1], []).append(fq)
    if not by_fq:
        return []

    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for fact in all_fact_rows:
        name_text = fact.get("name_text") or ""
        if fact.get("kind") != "call" or (
            name_text != "publishEvent" and not name_text.endswith(".publishEvent")
        ):
            continue
        args = _json_list(fact.get("args_json"))
        fpath, line = fact["file_path"], int(fact["line"])
        caller = _enclosing_callable(symbols_by_file, fpath, line) if args else None
        if caller is None:
            continue
        arg0 = args[0] if isinstance(args[0], dict) else {}
        ref_fq = (arg0.get("ref_fqname") or "").strip()
        arg_text = (arg0.get("text") or "").strip()
        cand: str | None = ref_fq or None
        if not cand and arg_text:
            lines = file_cache.lines(fpath)
            if re.fullmatch(r"[A-Za-z_]\w*", arg_text):
                _, cand = _find_local_var_ctor(
                    lines, int(caller.get("start_line") or 1), line, arg_text
                )
            elif arg_text.startswith("new"):
                _, stmt = _call_stmt_range(lines, line, int(caller.get("end_line") or line))
                m = _NEW_EXPR_RE.search(stmt or arg_text)
                if m:
                    cand = m.group(1).split("<", 1)[0]
        targets = by_fq.get(cand) or by_simple.get(cand.rsplit(".", 1)[-1], []) if cand else []
        for tgt_fq in targets:
            key = (caller["fqname"], tgt_fq, fpath, line)
            if tgt_fq != caller["fqname"] and key not in seen:
                seen.add(key)
                edges.append(
                    {
                        "source_fqname": caller["fqname"],
                        "target_fqname": tgt_fq,
                        "kind": "publishes",
                        "file": fpath,
                        "line": line,
                        "confidence": "heuristic",
                    }
                )
    return edges


def _resolve_arg_str(
    arg: Mapping[str, Any],
    file_path: str,
    const_by_fq: Mapping[str, str],
    const_by_file_name: Mapping[tuple[str, str], str],
) -> str | None:
    if arg.get("kind") == "literal":
        return _unquote(arg.get("text"))
    ref_fq = (arg.get("ref_fqname") or "").strip()
    if ref_fq in const_by_fq:
        return const_by_fq[ref_fq]
    txt = (arg.get("text") or "").strip()
    return const_by_file_name.get((file_path, txt)) if txt else None


def _resolve_ctor_job_id(
    call_facts: Sequence[Mapping[str, Any]],
    fallback_text: str,
    ctype: str | None,
    file_path: str,
    const_by_fq: Mapping[str, str],
    const_by_file_name: Mapping[tuple[str, str], str],
) -> str | None:
    for cf in call_facts:
        if ctype and (cf.get("name_text") or "").rsplit(".", 1)[-1] != ctype.rsplit(".", 1)[-1]:
            continue
        cargs = _json_list(cf.get("args_json"))
        if cargs and isinstance(cargs[0], dict):
            job_id = _resolve_arg_str(cargs[0], file_path, const_by_fq, const_by_file_name)
            if job_id:
                return job_id
    m = re.search(r"""new\s+[A-Za-z_][\w.<>]*\s*\(\s*["']([^"']+)["']""", fallback_text)
    return m.group(1) if m else None


def _resolve_job_dispatch_edges(
    all_fact_rows: Sequence[Mapping[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    symbols_by_fqname: Mapping[str, Mapping[str, Any]],
    file_cache: _RepoFileCache,
) -> list[dict[str, Any]]:
    const_by_fq: dict[str, str] = {}
    const_by_file_name: dict[tuple[str, str], str] = {}
    class_consts: list[tuple[str, str, str]] = []
    calls_by_fl: dict[tuple[str, int], list[Mapping[str, Any]]] = {}

    for fact in all_fact_rows:
        kind = fact.get("kind")
        if kind == "call":
            calls_by_fl.setdefault((fact["file_path"], int(fact["line"])), []).append(fact)
        elif kind == "literal_const":
            payload = _json_obj(fact.get("args_json"))
            val = payload.get("value") if isinstance(payload, dict) else None
            if not isinstance(val, str) or not val:
                continue
            fq = (fact.get("name_fqname") or "").strip()
            name = (fact.get("name_text") or "").strip()
            if fq:
                const_by_fq[fq] = val
                if "." in fq:
                    class_consts.append((fq.rsplit(".", 1)[0], name, val))
            if name:
                const_by_file_name[(fact["file_path"], name)] = val

    methods_by_class: dict[str, list[Mapping[str, Any]]] = {}
    for sym in symbols_by_fqname.values():
        if sym.get("kind") == "method" and "." in sym["fqname"]:
            methods_by_class.setdefault(sym["fqname"].rsplit(".", 1)[0], []).append(sym)

    handlers: dict[str, list[str]] = {}

    def add_handler(job_id: str, fq: str) -> None:
        if job_id and fq and fq not in handlers.setdefault(job_id, []):
            handlers[job_id].append(fq)

    for class_fq, cname, job_id in class_consts:
        if cname.upper() not in _JOB_CONST_NAMES and not class_fq.rsplit(".", 1)[-1].endswith(
            _JOB_CLASS_SUFFIXES
        ):
            continue
        methods = methods_by_class.get(class_fq, ())
        by_name = {m["name"]: m["fqname"] for m in methods}
        chosen = next((by_name[p] for p in _JOB_HANDLER_METHODS if p in by_name), None)
        if not chosen:
            non_triv = [m for m in methods if not m["name"].startswith(("get", "set", "is", "<"))]
            chosen = non_triv[0]["fqname"] if len(non_triv) == 1 else None
        if chosen:
            add_handler(job_id, chosen)

    for sym in symbols_by_fqname.values():
        if sym.get("kind") not in ("method", "function"):
            continue
        for dec in _json_list(sym.get("decorators_json")):
            if isinstance(dec, str):
                m = re.search(
                    r"@?(?:JobHandler|Job|TaskHandler|Worker)\(\s*[\"']([^\"']+)[\"']", dec
                )
                if m:
                    add_handler(m.group(1), sym["fqname"])

    for fact in all_fact_rows:
        if fact.get("kind") in ("call", "register") and (
            (fact.get("name_text") or "").rsplit(".", 1)[-1] in _JOB_REG_METHODS
        ):
            args = _json_list(fact.get("args_json"))
            if len(args) >= 2 and isinstance(args[0], dict) and isinstance(args[1], dict):
                jid = _resolve_arg_str(args[0], fact["file_path"], const_by_fq, const_by_file_name)
                tfq = (args[1].get("ref_fqname") or "").strip()
                if jid and tfq in symbols_by_fqname:
                    add_handler(jid, tfq)

    if not handlers:
        return []

    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for fact in all_fact_rows:
        if fact.get("kind") != "call":
            continue
        if (fact.get("name_text") or "").rsplit(".", 1)[-1] not in _JOB_SUBMIT_METHODS:
            continue
        args = _json_list(fact.get("args_json"))
        if not args or not isinstance(args[0], dict):
            continue
        fpath, line = fact["file_path"], int(fact["line"])
        caller = _enclosing_callable(symbols_by_file, fpath, line)
        if caller is None:
            continue

        job_id = _resolve_arg_str(args[0], fpath, const_by_fq, const_by_file_name)
        if job_id is None:
            arg_text = (args[0].get("text") or "").strip()
            lines = file_cache.lines(fpath)
            if re.fullmatch(r"[A-Za-z_]\w*", arg_text):
                cln, ctype = _find_local_var_ctor(
                    lines, int(caller.get("start_line") or 1), line, arg_text
                )
                if cln is not None:
                    end_ln, stmt = _call_stmt_range(lines, cln, line)
                    ctor_facts = [
                        cf
                        for ln in range(cln, end_ln + 1)
                        for cf in calls_by_fl.get((fpath, ln), ())
                    ]
                    job_id = _resolve_ctor_job_id(
                        ctor_facts,
                        stmt,
                        ctype,
                        fpath,
                        const_by_fq,
                        const_by_file_name,
                    )
            elif (args[0].get("ctor") and args[0].get("ref_fqname")) or arg_text.startswith("new"):
                end_ln, stmt = _call_stmt_range(lines, line, int(caller.get("end_line") or line))
                m_new = _NEW_EXPR_RE.search(stmt or arg_text)
                ctype = (
                    str(args[0]["ref_fqname"]).rsplit(".", 1)[-1]
                    if args[0].get("ctor") and args[0].get("ref_fqname")
                    else m_new.group(1).split("<", 1)[0]
                    if m_new
                    else None
                )
                if ctype:
                    ctor_facts = [
                        cf
                        for ln in range(line, end_ln + 1)
                        for cf in calls_by_fl.get((fpath, ln), ())
                    ]
                    job_id = _resolve_ctor_job_id(
                        ctor_facts,
                        stmt or arg_text,
                        ctype,
                        fpath,
                        const_by_fq,
                        const_by_file_name,
                    )

        for tgt_fq in handlers.get(job_id or "", ()):
            key = (caller["fqname"], tgt_fq, fpath, line)
            if tgt_fq != caller["fqname"] and key not in seen:
                seen.add(key)
                edges.append(
                    {
                        "source_fqname": caller["fqname"],
                        "target_fqname": tgt_fq,
                        "kind": "calls",
                        "file": fpath,
                        "line": line,
                        "confidence": "heuristic",
                    }
                )
    return edges


def _pick_endpoints(
    eps: Sequence[dict[str, Any]], *, route_hint: str | None = None, prefer_health: bool = False
) -> list[dict[str, Any]]:
    if route_hint:
        exact = [ep for ep in eps if (ep.get("metadata") or {}).get("route") == route_hint]
        if exact:
            return exact
    is_health = lambda ep: any(  # noqa: E731
        h in str((ep.get("metadata") or {}).get("route") or "").lower() for h in _HEALTH_HINTS
    )
    if prefer_health:
        health = [ep for ep in eps if is_health(ep)]
        gets = [ep for ep in health if (ep.get("metadata") or {}).get("method") == "GET"]
        return gets or health or list(eps[:1])
    return [ep for ep in eps if not is_health(ep)] or list(eps)


def _find_line_near(lines: Sequence[str], start_line: int, token: str) -> int:
    for idx in range(max(1, start_line), min(len(lines), start_line + 80) + 1):
        if token in lines[idx - 1]:
            return idx
    return start_line


def _resolve_polyglot_sidecar_links(
    infra_rows: Sequence[Mapping[str, Any]],
    entrypoint_nodes: Sequence[Mapping[str, Any]],
    boundary_candidates: Sequence[dict[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    repo: Path,
    file_cache: _RepoFileCache,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    http_eps = [
        n
        for n in entrypoint_nodes
        if n.get("kind") == "entrypoint" and (n.get("metadata") or {}).get("kind") == "http"
    ]
    repo_resolved = repo.resolve()
    compose_services: list[dict[str, Any]] = []
    in_repo: dict[str, dict[str, Any]] = {}

    for row in infra_rows:
        if row.get("kind") != "compose":
            continue
        summary = _json_obj(row.get("summary_json"))
        if not isinstance(summary, dict) or summary.get("type") != "service":
            continue
        sname = str(summary.get("service") or "").strip()
        if not sname:
            continue
        fpath, sline = row["file_path"], int(row["line"])
        compose_services.append(
            {
                "name": sname,
                "file": fpath,
                "line": sline,
                "environment": summary.get("environment") or {},
            }
        )
        bval = summary.get("build")
        raw_ctx = (
            bval.strip()
            if isinstance(bval, str)
            else (
                bval["context"].strip()
                if isinstance(bval, dict) and isinstance(bval.get("context"), str)
                else ""
            )
        )
        if not raw_ctx or "://" in raw_ctx or raw_ctx.startswith("git@"):
            continue
        try:
            ctx_abs = ((repo / fpath).parent / raw_ctx).resolve()
            if not ctx_abs.is_relative_to(repo_resolved):
                continue
            ctx_rel = ctx_abs.relative_to(repo_resolved).as_posix()
        except OSError:
            continue
        if not ctx_rel or ctx_rel == ".":
            continue
        eps = [
            ep
            for ep in http_eps
            if ep.get("file") == ctx_rel or str(ep.get("file") or "").startswith(f"{ctx_rel}/")
        ]
        if eps:
            in_repo[sname.lower()] = {
                "name": sname,
                "file": fpath,
                "line": sline,
                "endpoints": eps,
            }

    if not in_repo:
        return [], list(boundary_candidates)

    sidecar_edges: list[dict[str, Any]] = []
    env_key_to_svc: dict[str, str] = {}

    for svc in in_repo.values():
        doc = file_cache.yaml_doc(svc["file"])
        scfg = (doc.get("services") or {}).get(svc["name"]) if isinstance(doc, dict) else None
        if not isinstance(scfg, dict) or not isinstance(scfg.get("healthcheck"), dict):
            continue
        hc = scfg["healthcheck"]
        if hc.get("disable"):
            continue
        traw = hc.get("test")
        tstr = " ".join(str(x) for x in traw) if isinstance(traw, list) else str(traw or "")
        m_url = _URL_RE.search(tstr)
        hc_line = _find_line_near(file_cache.lines(svc["file"]), svc["line"], "healthcheck:")
        for ep in _pick_endpoints(
            svc["endpoints"], route_hint=m_url.group(2) if m_url else None, prefer_health=True
        ):
            sidecar_edges.append(
                {
                    "source": f"file:{svc['file']}",
                    "target": ep["id"],
                    "kind": "http_request",
                    "file": svc["file"],
                    "line": hc_line,
                    "confidence": "config",
                }
            )

    for csvc in compose_services:
        env = csvc["environment"]
        if not isinstance(env, Mapping):
            continue
        lines = file_cache.lines(csvc["file"])
        for ek, ev in env.items():
            unwrapped = (
                re.sub(r"\$\{[^:}]+:-?([^}]*)\}", r"\1", ev).strip() if isinstance(ev, str) else ""
            )
            m = _URL_RE.search(unwrapped) if unwrapped else None
            if not m:
                continue
            host = m.group(1).lower()
            if host not in in_repo or host == csvc["name"].lower():
                continue
            env_key_to_svc[str(ek).lower()] = host
            env_line = _find_line_near(lines, csvc["line"], str(ek))
            hint = m.group(2) if m.group(2) and m.group(2) != "/" else None
            for ep in _pick_endpoints(in_repo[host]["endpoints"], route_hint=hint):
                sidecar_edges.append(
                    {
                        "source": f"file:{csvc['file']}",
                        "target": ep["id"],
                        "kind": "http_request",
                        "file": csvc["file"],
                        "line": env_line,
                        "confidence": "config",
                    }
                )

    prop_to_svc: dict[str, str] = dict(env_key_to_svc)
    for row in infra_rows:
        summary = _json_obj(row.get("summary_json"))
        if not isinstance(summary, dict) or summary.get("type") != "config_binding":
            continue
        key_l = str(summary.get("key") or "").strip().lower()
        if not key_l:
            continue
        env_var = str(summary.get("env_var") or "").strip().lower()
        url_host = str(summary.get("url_host") or "").strip().lower()
        if env_var in env_key_to_svc:
            prop_to_svc[key_l] = env_key_to_svc[env_var]
        elif url_host in in_repo:
            prop_to_svc[key_l] = url_host
        elif "://" in str(summary.get("value") or ""):
            host = (urlparse(str(summary["value"])).hostname or "").lower()
            if host in in_repo:
                prop_to_svc[key_l] = host

    remaining: list[dict[str, Any]] = []
    for cand in boundary_candidates:
        target = str(cand.get("target") or "")
        svc_key = (
            target[len("ext:host:") :].lower()
            if target.startswith("ext:host:")
            else (
                prop_to_svc.get(target[len("ext:cfg:") :].lower())
                if target.startswith("ext:cfg:")
                else None
            )
        )
        if not svc_key or svc_key not in in_repo:
            remaining.append(cand)
            continue
        eps = in_repo[svc_key]["endpoints"]
        cfile, cline = cand["file"], int(cand["line"])
        csym = _enclosing_callable(symbols_by_file, cfile, cline)
        lines = file_cache.lines(cfile)
        body = "\n".join(
            lines[max(1, int(csym["start_line"])) - 1 : int(csym["end_line"])]
            if csym is not None
            else lines
        )
        matched = [
            ep
            for ep in eps
            if (r := (ep.get("metadata") or {}).get("route")) and r != "/" and r in body
        ]
        for ep in matched or _pick_endpoints(eps):
            sidecar_edges.append(
                {
                    "source_fqname": cand["source_fqname"],
                    "target": ep["id"],
                    "kind": "http_request",
                    "file": cfile,
                    "line": cline,
                    "confidence": "config",
                }
            )
    return sidecar_edges, remaining


def resolve_event_job_and_sidecar_dispatches(
    *,
    all_fact_rows: Sequence[Mapping[str, Any]],
    entrypoint_rows: Sequence[Mapping[str, Any]],
    entrypoint_nodes: Sequence[Mapping[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    symbols_by_fqname: Mapping[str, Mapping[str, Any]],
    infra_rows: Sequence[Mapping[str, Any]],
    boundary_candidates: Sequence[dict[str, Any]],
    repo: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Resolve Spring @EventListener, async job-ID, and polyglot HTTP sidecar links."""
    file_cache = _RepoFileCache(repo)
    event_edges = _resolve_event_listener_edges(
        all_fact_rows, entrypoint_rows, symbols_by_file, file_cache
    )
    job_edges = _resolve_job_dispatch_edges(
        all_fact_rows, symbols_by_file, symbols_by_fqname, file_cache
    )
    polyglot_edges, remaining_candidates = _resolve_polyglot_sidecar_links(
        infra_rows, entrypoint_nodes, boundary_candidates, symbols_by_file, repo, file_cache
    )
    return event_edges + job_edges, polyglot_edges, remaining_candidates
