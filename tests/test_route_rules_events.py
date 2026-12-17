# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for declarative event_listener packs (Socket.IO + Python/JS/Rust/Go job roots)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.route_rules import (
    evaluate_route_example,
    generate_coverage_matrix,
    load_builtin_route_packs,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_and_reach(
    repo: Path, cache_dir: Path, target: str
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    store = IndexStore(paths.index_db)
    try:
        eps = store.get_entrypoint_records()
        reach = query_reach(store.conn, target)
        return eps, reach
    finally:
        store.close()


def test_event_listener_packs_registered_and_examples_pass() -> None:
    packs = load_builtin_route_packs()
    pack_ids = {p.id for p in packs}
    expected_ids = {
        "builtin:routes.socketio",
        "builtin:routes.saq",
        "builtin:routes.arq",
        "builtin:routes.celery",
        "builtin:routes.apscheduler",
        "builtin:routes.node-cron",
        "builtin:routes.croner",
        "builtin:routes.bree",
        "builtin:routes.loco-workers",
        "builtin:routes.go-cron",
    }
    assert expected_ids.issubset(pack_ids)

    matrix = generate_coverage_matrix(packs)
    assert matrix == generate_coverage_matrix(packs)
    event_packs = [p for p in packs if p.primitive == "event_listener"]
    assert len(event_packs) >= 10
    for pack in event_packs:
        for pos in pack.examples.get("positive", ()):
            actual, expected = evaluate_route_example(pos, packs)
            assert expected, f"Positive example {pos!r} must expect a route"
            assert actual == expected, f"Pack {pack.id} failed {pos!r}: {actual}"
        for neg in pack.examples.get("negative", ()):
            actual, expected = evaluate_route_example(neg, packs)
            assert expected == []
            assert actual == [], f"Pack {pack.id} matched negative {neg!r}: {actual}"


def test_socketio_event_listener_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        json.dumps({"name": "rt-app", "dependencies": {"socket.io": "^4.7.0"}}),
    )
    _write(
        repo / "server" / "monitor-service.js",
        "function saveMonitor(data) { return data; }\nmodule.exports = { saveMonitor };\n",
    )
    _write(
        repo / "server" / "socket-handler.js",
        (
            "const { saveMonitor } = require('./monitor-service');\n"
            "function registerHandlers(io) {\n"
            "  io.on('connection', (socket) => {\n"
            "    socket.on('monitor:save', async (data) => {\n"
            "      saveMonitor(data);\n"
            "    });\n"
            "  });\n"
            "  process.on('SIGINT', () => {});\n"
            "}\n"
            "module.exports = { registerHandlers };\n"
        ),
    )
    eps, reach = _index_and_reach(repo, cache, "saveMonitor")
    events = [e for e in eps if e["kind"] == "event"]
    triggers = {e["route_or_trigger"] for e in events}
    assert "connection" in triggers
    assert "monitor:save" in triggers
    assert "SIGINT" not in triggers
    assert any(
        c["entrypoint"]["kind"] == "event" and c["entrypoint"]["route_or_trigger"] == "monitor:save"
        for c in reach["chains"]
    )


def test_socketio_client_only_negative(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        json.dumps({"name": "fe-app", "dependencies": {"socket.io-client": "^4.7.0"}}),
    )
    _write(
        repo / "client" / "ws.js",
        (
            "import { io } from 'socket.io-client';\n"
            "const socket = io();\n"
            "socket.on('ping', () => {});\n"
        ),
    )
    run_index(repo, offline=True, force_full=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    store = IndexStore(paths.index_db)
    try:
        events = [e for e in store.get_entrypoint_records() if e["kind"] == "event"]
    finally:
        store.close()
    assert events == []


def test_python_saq_arq_celery_apscheduler_job_roots_and_reach(tmp_path: Path) -> None:
    # 1. SAQ (litestar-fullstack pattern)
    saq_repo = tmp_path / "saq_repo"
    _write(
        saq_repo / "pyproject.toml",
        '[project]\nname = "saq-app"\ndependencies = ["saq>=0.15", "litestar-saq>=0.2"]\n',
    )
    _write(saq_repo / "app" / "__init__.py", "")
    _write(saq_repo / "app" / "mailer.py", "def deliver_email(to):\n    return to\n")
    _write(
        saq_repo / "app" / "tasks.py",
        (
            "from app.mailer import deliver_email\n\n"
            "async def send_digest(ctx, user_id):\n"
            "    return deliver_email(user_id)\n\n"
            "async def cleanup_sessions(ctx):\n"
            "    return True\n"
        ),
    )
    _write(
        saq_repo / "app" / "worker.py",
        (
            "from saq import CronJob, Queue\n"
            "from app.tasks import cleanup_sessions, send_digest\n\n"
            "queue = Queue.from_url('redis://localhost', functions=[send_digest])\n"
            "cron = CronJob(cleanup_sessions, cron='0 * * * *')\n"
        ),
    )
    eps, reach = _index_and_reach(saq_repo, tmp_path / "saq_cache", "app.mailer.deliver_email")
    jobs = [e for e in eps if e["kind"] == "job"]
    assert {j["symbol_fqname"] for j in jobs} >= {
        "app.tasks.send_digest",
        "app.tasks.cleanup_sessions",
    }
    assert any(c["entrypoint"]["kind"] == "job" for c in reach["chains"])

    # 2. arq
    arq_repo = tmp_path / "arq_repo"
    _write(arq_repo / "pyproject.toml", '[project]\nname = "arq-app"\ndependencies = ["arq"]\n')
    _write(
        arq_repo / "worker.py",
        (
            "from arq import cron\n\n"
            "def charge_card():\n    return 1\n\n"
            "async def process_order(ctx):\n    return charge_card()\n\n"
            "async def nightly_sync(ctx):\n    return 2\n\n"
            "class WorkerSettings:\n"
            "    functions = [process_order]\n"
            "    cron_jobs = [cron(nightly_sync, hour=2)]\n"
        ),
    )
    eps, reach = _index_and_reach(arq_repo, tmp_path / "arq_cache", "worker.charge_card")
    assert {"worker.process_order", "worker.nightly_sync"}.issubset(
        {e["symbol_fqname"] for e in eps if e["kind"] == "job"}
    )
    assert any(c["entrypoint"]["kind"] == "job" for c in reach["chains"])

    # 3. Celery + APScheduler
    cel_repo = tmp_path / "cel_repo"
    _write(
        cel_repo / "pyproject.toml",
        '[project]\nname = "cel-app"\ndependencies = ["celery", "apscheduler"]\n',
    )
    _write(
        cel_repo / "jobs.py",
        (
            "from celery import Celery, shared_task\n"
            "from apscheduler.schedulers.background import BackgroundScheduler\n\n"
            "app = Celery('demo')\n"
            "scheduler = BackgroundScheduler()\n\n"
            "def write_ledger():\n    return 1\n\n"
            "@app.task\n"
            "def settle_invoice():\n    return write_ledger()\n\n"
            "@scheduler.scheduled_job('interval', minutes=5)\n"
            "def heartbeat():\n    return True\n\n"
            "def prune_tokens():\n    return True\n\n"
            "scheduler.add_job(prune_tokens, 'cron', hour=0)\n"
        ),
    )
    eps, reach = _index_and_reach(cel_repo, tmp_path / "cel_cache", "jobs.write_ledger")
    job_fqs = {e["symbol_fqname"] for e in eps if e["kind"] == "job"}
    assert {"jobs.settle_invoice", "jobs.heartbeat", "jobs.prune_tokens"}.issubset(job_fqs)
    assert any(c["entrypoint"]["kind"] == "job" for c in reach["chains"])


def test_js_node_cron_croner_bree_job_roots_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "js_jobs"
    _write(
        repo / "package.json",
        json.dumps(
            {
                "name": "js-jobs",
                "dependencies": {"node-cron": "^3.0.0", "croner": "^8.0.0", "bree": "^9.0.0"},
            }
        ),
    )
    _write(
        repo / "server" / "cleanup.js",
        (
            "function deleteExpired() { return true; }\n"
            "function runCleanup() { return deleteExpired(); }\n"
            "module.exports = { deleteExpired, runCleanup };\n"
        ),
    )
    _write(
        repo / "server" / "status.js",
        "function refreshStatus() { return 'ok'; }\nmodule.exports = { refreshStatus };\n",
    )
    _write(
        repo / "jobs" / "billing-sync.js",
        "function syncBilling() { return true; }\nmodule.exports = syncBilling;\n",
    )
    _write(
        repo / "server" / "scheduler.js",
        (
            "const cron = require('node-cron');\n"
            "const { Cron } = require('croner');\n"
            "const Bree = require('bree');\n"
            "const { runCleanup } = require('./cleanup');\n"
            "const { refreshStatus } = require('./status');\n\n"
            "cron.schedule('*/5 * * * *', runCleanup);\n"
            "new Cron('0 * * * *', () => {\n"
            "  refreshStatus();\n"
            "});\n"
            "const bree = new Bree({ jobs: [{ name: 'billing-sync' }] });\n"
        ),
    )
    eps, reach_clean = _index_and_reach(repo, tmp_path / "cache1", "deleteExpired")
    jobs = [e for e in eps if e["kind"] == "job"]
    triggers = {j["route_or_trigger"] for j in jobs}
    assert "*/5 * * * *" in triggers
    assert "0 * * * *" in triggers
    assert "billing-sync" in triggers
    assert any(c["entrypoint"]["kind"] == "job" for c in reach_clean["chains"])

    _, reach_status = _index_and_reach(repo, tmp_path / "cache2", "refreshStatus")
    assert any(
        c["entrypoint"]["kind"] == "job" and c["entrypoint"]["route_or_trigger"] == "0 * * * *"
        for c in reach_status["chains"]
    )


def test_rust_loco_workers_and_scheduler_reach(tmp_path: Path) -> None:
    repo = tmp_path / "loco_repo"
    _write(
        repo / "Cargo.toml",
        '[package]\nname = "demo"\nversion = "0.1.0"\n[dependencies]\nloco-rs = "0.10"\n',
    )
    _write(
        repo / "src" / "mailer.rs",
        "pub fn send_smtp() {}\n",
    )
    _write(
        repo / "src" / "workers" / "email.rs",
        (
            "use crate::mailer::send_smtp;\n"
            "pub struct EmailWorker;\n"
            "impl BackgroundWorker<String> for EmailWorker {\n"
            "    async fn perform(&self, _args: String) {\n"
            "        send_smtp();\n"
            "    }\n"
            "}\n"
        ),
    )
    _write(
        repo / "src" / "tasks" / "cleanup.rs",
        ("pub struct CleanupTask;\nimpl Task for CleanupTask {\n    async fn run(&self) {}\n}\n"),
    )
    _write(
        repo / "tests_cfg" / "fake_worker.rs",
        (
            "pub struct FakeWorker;\n"
            "impl BackgroundWorker<String> for FakeWorker {\n"
            "    async fn perform(&self, _a: String) {}\n"
            "}\n"
        ),
    )
    eps, reach = _index_and_reach(repo, tmp_path / "rust_cache", "send_smtp")
    jobs = [e for e in eps if e["kind"] == "job"]
    assert any("EmailWorker" in (j.get("symbol_fqname") or "") for j in jobs)
    assert any("CleanupTask" in (j.get("symbol_fqname") or "") for j in jobs)
    assert not any("tests_cfg" in j["file_path"] for j in jobs)
    assert any(c["entrypoint"]["kind"] == "job" for c in reach["chains"])


def test_go_cron_job_roots_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "go_repo"
    _write(
        repo / "go.mod",
        (
            "module example.com/cronapp\n\ngo 1.22\n\n"
            "require (\n\tgithub.com/robfig/cron/v3 v3.0.1\n"
            "\tgithub.com/go-co-op/gocron v1.37.0\n)\n"
        ),
    )
    _write(
        repo / "main.go",
        (
            "package main\n\n"
            'import (\n\t"github.com/robfig/cron/v3"\n\t"github.com/go-co-op/gocron"\n)\n\n'
            "func writeAudit() {}\n"
            "func syncInventory() { writeAudit() }\n"
            "func rotateLogs() {}\n\n"
            "func setup() {\n"
            "\tc := cron.New()\n"
            '\tc.AddFunc("@every 1m", syncInventory)\n'
            "\ts := gocron.NewScheduler(nil)\n"
            "\ts.Every(1).Minute().Do(rotateLogs)\n"
            "}\n"
        ),
    )
    eps, reach = _index_and_reach(repo, tmp_path / "go_cache", "writeAudit")
    jobs = [e for e in eps if e["kind"] == "job"]
    assert any(j.get("symbol_fqname", "").endswith("syncInventory") for j in jobs)
    assert any(j.get("symbol_fqname", "").endswith("rotateLogs") for j in jobs)
    assert any(c["entrypoint"]["kind"] == "job" for c in reach["chains"])


def test_shared_module_inline_callback_reach(tmp_path: Path) -> None:
    repo = tmp_path / "shared_mod_repo"
    _write(
        repo / "package.json",
        json.dumps({"name": "shared-rt", "dependencies": {"socket.io": "^4.7.0"}}),
    )
    _write(
        repo / "server" / "svc.js",
        "function handlePing() { return 1; }\nmodule.exports = { handlePing };\n",
    )
    _write(
        repo / "server" / "index.js",
        (
            "const { handlePing } = require('./svc');\n"
            "function attach(io) {\n"
            "  io.on('ping:save', () => {\n"
            "    handlePing();\n"
            "  });\n"
            "}\n"
            "module.exports = { attach };\n"
        ),
    )
    _write(
        repo / "server" / "index.ts",
        "export function helperInit(): number { return 0; }\n",
    )
    eps, reach = _index_and_reach(repo, tmp_path / "shared_cache", "handlePing")
    events = [e for e in eps if e["kind"] == "event" and e["route_or_trigger"] == "ping:save"]
    assert len(events) == 1
    assert (events[0].get("symbol_fqname") or "").endswith("@server/index.js")
    assert any(
        c["entrypoint"]["kind"] == "event" and c["entrypoint"]["route_or_trigger"] == "ping:save"
        for c in reach["chains"]
    )


def test_go_cron_do_and_newtask_reject_unrelated_receivers_and_files(tmp_path: Path) -> None:
    repo = tmp_path / "go_fp_repo"
    _write(
        repo / "go.mod",
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/go-co-op/gocron v1.37.0\n",
    )
    _write(
        repo / "other.go",
        (
            "package main\n\n"
            'import "net/http"\n\n'
            "func initFn() {}\n"
            "func runOther(once interface{ Do(func()) }, "
            "client *http.Client, req *http.Request) {\n"
            "\tonce.Do(initFn)\n"
            "\tclient.Do(req)\n"
            "}\n"
        ),
    )
    _write(
        repo / "sched.go",
        (
            "package main\n\n"
            'import "github.com/go-co-op/gocron"\n\n'
            "func onceInit() {}\n"
            "func rotateLogs() {}\n"
            "func runTask() {}\n"
            "func setupSched(once interface{ Do(func()) }) {\n"
            "\tonce.Do(onceInit)\n"
            "\ts := gocron.NewScheduler(nil)\n"
            "\ts.Every(1).Minute().Do(rotateLogs)\n"
            "\t_ = gocron.NewTask(runTask)\n"
            "}\n"
        ),
    )
    eps, _ = _index_and_reach(repo, tmp_path / "go_fp_cache", "rotateLogs")
    jobs = [e for e in eps if e["kind"] == "job"]
    assert len(jobs) == 2
    assert all(j["file_path"] == "sched.go" for j in jobs)
    names = {j["name"] for j in jobs}
    assert {"rotateLogs", "runTask"} == names


def test_bree_job_links_to_job_file_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "bree_repo"
    _write(
        repo / "package.json",
        json.dumps({"name": "bree-app", "dependencies": {"bree": "^9.0.0"}}),
    )
    _write(
        repo / "jobs" / "billing-sync.js",
        "function syncBilling() { return true; }\nmodule.exports = syncBilling;\n",
    )
    _write(
        repo / "jobs" / "cleanup.js",
        "function runJobCleanup() { return true; }\nmodule.exports = runJobCleanup;\n",
    )
    _write(
        repo / "custom" / "runner.js",
        "function runCustom() { return true; }\nmodule.exports = runCustom;\n",
    )
    _write(
        repo / "server" / "scheduler.js",
        (
            "const Bree = require('bree');\n"
            "function cleanup() { return false; }\n"
            "const bree = new Bree({\n"
            "  jobs: [\n"
            "    { name: 'billing-sync' },\n"
            "    'cleanup',\n"
            "    { name: 'custom-job', path: '../custom/runner.js' },\n"
            "  ],\n"
            "});\n"
        ),
    )
    eps, reach = _index_and_reach(repo, tmp_path / "bree_cache", "syncBilling")
    by_trig = {e["route_or_trigger"]: e for e in eps if e["kind"] == "job"}
    assert (by_trig["billing-sync"].get("symbol_fqname") or "").endswith("syncBilling")
    assert (by_trig["cleanup"].get("symbol_fqname") or "").endswith("runJobCleanup")
    assert (by_trig["custom-job"].get("symbol_fqname") or "").endswith("runCustom")
    assert any(
        c["entrypoint"]["kind"] == "job" and c["entrypoint"]["route_or_trigger"] == "billing-sync"
        for c in reach["chains"]
    )


def test_symbol_resolver_deterministic_callable_preference() -> None:
    import sqlite3

    from arch_indexer.core.route_rules import _SymbolResolver

    def _build(reverse: bool) -> _SymbolResolver:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE files (path TEXT PRIMARY KEY, module TEXT, language TEXT)")
        conn.execute(
            "CREATE TABLE symbols (fqname TEXT PRIMARY KEY, name TEXT, kind TEXT, "
            "file_path TEXT, start_line INTEGER, end_line INTEGER)"
        )
        conn.execute('CREATE TABLE "references" (file_path TEXT, symbol_fqname TEXT)')
        conn.execute("INSERT INTO files VALUES ('a.py', 'a', 'python')")
        rows = [
            ("a.dup_var", "dup", "variable", "a.py", 10, 10),
            ("a.dup_fn", "dup", "function", "a.py", 10, 15),
        ]
        if reverse:
            rows.reverse()
        conn.executemany("INSERT INTO symbols VALUES (?, ?, ?, ?, ?, ?)", rows)
        refs = [("a.py", "b.z_ref"), ("a.py", "b.a_ref")]
        if reverse:
            refs.reverse()
        conn.executemany('INSERT INTO "references" VALUES (?, ?)', refs)
        return _SymbolResolver(conn, "python")

    r1, r2 = _build(False), _build(True)
    assert r1.resolve("dup", "a.py") == "a.dup_fn"
    assert r2.resolve("dup", "a.py") == "a.dup_fn"
    assert r1.by_file_line[("a.py", 10)] == "a.dup_fn"
    assert r2.by_file_line[("a.py", 10)] == "a.dup_fn"
    assert r1.refs_by_file["a.py"] == r2.refs_by_file["a.py"]



def _job_rule_pairs(repo: Path, cache_dir: Path) -> list[tuple[str, str]]:
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    store = IndexStore(paths.index_db)
    try:
        rows = store.conn.execute(
            "SELECT symbol_fqname, rule_id FROM entrypoints WHERE kind = 'job'"
        ).fetchall()
    finally:
        store.close()
    return sorted((r[0], r[1]) for r in rows)


_SAQ_WORKER = (
    "from saq import Queue\n\nasync def real_job(ctx):\n    return 1\n\n"
    "queue = Queue.from_url('redis://localhost', functions=[real_job])\n"
)


def test_saq_pack_ignores_non_saq_task_decorators(tmp_path: Path) -> None:
    # SAQ registers jobs via Queue(functions=[...]) / CronJob(...), not a ``task``
    # decorator (https://saq-py.readthedocs.io), so invoke's ``@task`` must not
    # become a SAQ root.
    repo = tmp_path / "saq_invoke"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "si"\ndependencies = ["saq", "invoke"]\n',
    )
    _write(repo / "tasks.py", "from invoke import task\n\n@task\ndef build(c):\n    return c\n")
    _write(repo / "worker.py", _SAQ_WORKER)
    pairs = _job_rule_pairs(repo, tmp_path / "cache_si")
    assert ("worker.real_job", "builtin:routes.saq") in pairs
    assert not any(fq == "tasks.build" for fq, _ in pairs)


def test_celery_task_not_duplicated_by_saq_pack(tmp_path: Path) -> None:
    # In a repo using both saq and celery, ``@app.task`` is a Celery root only.
    repo = tmp_path / "saq_celery"
    _write(
        repo / "pyproject.toml",
        '[project]\nname = "sc"\ndependencies = ["saq", "celery"]\n',
    )
    _write(
        repo / "celery_jobs.py",
        "from celery import Celery\n\napp = Celery('x')\n\n"
        "@app.task\ndef reconcile():\n    return 1\n",
    )
    _write(repo / "worker.py", _SAQ_WORKER)
    pairs = _job_rule_pairs(repo, tmp_path / "cache_sc")
    assert ("worker.real_job", "builtin:routes.saq") in pairs
    assert [rid for fq, rid in pairs if fq == "celery_jobs.reconcile"] == [
        "builtin:routes.celery"
    ]
