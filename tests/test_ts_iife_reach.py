"""Tests for A-2b: TS/JS async-IIFE boot, Socket.IO, registry, and callback-table reach."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.bench.reach_bench import _chain_matches_query
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _index_and_reach(repo: Path, tmp_path: Path, target: str) -> list[dict]:
    cache_dir = tmp_path / "cache"
    run_index(
        repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(tmp_path / "docs")
    )
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        return query_reach(store.conn, target).get("chains", [])
    finally:
        store.close()


def test_async_iife_listen_and_callback_table_reach(tmp_path: Path) -> None:
    """Async IIFE -> httpServer.listen -> initBackgroundJobs -> callback-table jobFunc reaches."""
    repo = tmp_path / "repo"
    srv = repo / "server"
    (srv / "jobs").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "iife-cron-app"}\n')
    (srv / "check-version.js").write_text(
        "function startInterval() { return 1; }\nmodule.exports = { startInterval };\n"
    )
    (srv / "jobs" / "clear-old-data.js").write_text(
        "async function clearOldData() { return true; }\nmodule.exports = { clearOldData };\n"
    )
    (srv / "jobs.js").write_text(
        'const { clearOldData } = require("./jobs/clear-old-data");\n'
        'const Cron = require("croner");\n'
        'const jobs = [\n  { name: "clear", interval: "14 03 * * *", jobFunc: clearOldData }\n];\n'
        "const initBackgroundJobs = async function () {\n"
        "  for (const job of jobs) { new Cron(job.interval, { name: job.name }, job.jobFunc); }\n"
        "};\nmodule.exports = { initBackgroundJobs };\n"
    )
    (srv / "server.js").write_text(
        'const { initBackgroundJobs } = require("./jobs");\n'
        'const checkVersion = require("./check-version");\n'
        "const httpServer = { listen: (_p, _h, cb) => cb() };\n"
        "(async () => {\n  httpServer.listen(3000, '0.0.0.0', async () => {\n"
        "    await initBackgroundJobs();\n    checkVersion.startInterval();\n  });\n})();\n"
    )

    assert any(
        _chain_matches_query(c, "server/server.js:<async IIFE>", 1)
        for c in _index_and_reach(repo, tmp_path / "v", "server.check-version.startInterval")
    )
    assert any(
        _chain_matches_query(c, "server/server.js:<async IIFE>", 2)
        for c in _index_and_reach(repo, tmp_path / "c", "server.jobs.clear-old-data.clearOldData")
    )


def test_socketio_and_registry_dispatch_reach(tmp_path: Path) -> None:
    """Socket.IO handler -> Notification.send -> providerList[type].send reaches SMTP.send."""
    repo = tmp_path / "repo"
    srv = repo / "server"
    (srv / "notification-providers").mkdir(parents=True)
    (repo / "package.json").write_text(
        '{"name": "socket-registry-app", "dependencies": {"socket.io": "^4.0.0"}}\n'
    )
    (srv / "notification-providers" / "smtp.js").write_text(
        'class SMTP {\n  name = "smtp";\n  async send(n, m) { return m; }\n}\n'
        "module.exports = SMTP;\n"
    )
    (srv / "notification.js").write_text(
        'const SMTP = require("./notification-providers/smtp");\n'
        "class Notification {\n  static providerList = {};\n"
        "  static init() {\n    this.providerList = {};\n    const list = [new SMTP()];\n"
        "    for (let item of list) { this.providerList[item.name] = item; }\n  }\n"
        "  static async send(n, m) { return this.providerList[n.type].send(n, m); }\n"
        "}\nmodule.exports = { Notification };\n"
    )
    (srv / "server.js").write_text(
        'const { Server } = require("socket.io");\n'
        'const { Notification } = require("./notification");\n'
        'const io = new Server();\nio.on("connection", (socket) => {\n'
        '  socket.on("testNotification", async (n, cb) => {\n'
        '    cb(await Notification.send(n, "ok"));\n  });\n});\n'
    )

    assert any(
        _chain_matches_query(c, "socket.io:testNotification", 1)
        for c in _index_and_reach(repo, tmp_path / "n", "server.notification.Notification.send")
    )
    assert any(
        _chain_matches_query(c, "socket.io:testNotification", 2)
        for c in _index_and_reach(
            repo, tmp_path / "s", "server.notification-providers.smtp.SMTP.send"
        )
    )


def test_direct_object_registry_dispatch_reach(tmp_path: Path) -> None:
    """Module-level object registry dispatch resolves registry[kind].run()."""
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "obj-registry"}\n')
    (src / "handlers.ts").write_text(
        "export class EmailHandler { run(): void {} }\n"
        "export class WebhookHandler { run(): void {} }\n"
    )
    (src / "app.ts").write_text(
        'import { Server } from "socket.io";\n'
        'import { EmailHandler, WebhookHandler } from "./handlers";\n'
        "const registry = { email: new EmailHandler(), webhook: new WebhookHandler() };\n"
        "export function dispatch(kind: string): void { registry[kind].run(); }\n"
        "const io = new Server();\n"
        "io.on('connection', (socket) => {\n"
        "  socket.on('notify', (k: string) => dispatch(k));\n});\n"
    )

    assert any(
        _chain_matches_query(c, "socket.io:notify", 2)
        for c in _index_and_reach(repo, tmp_path / "o", "src.handlers.EmailHandler.run")
    )


def test_commonjs_multiple_requires_and_loop_scoping(tmp_path: Path) -> None:
    """Later CommonJS requires are not dropped and loop variables are scoped per loop."""
    repo = tmp_path / "repo"
    srv = repo / "server"
    srv.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "cjs-loop-scope"}\n')
    (srv / "a.js").write_text("function run() { return 1; }\nmodule.exports = { run };\n")
    (srv / "b.js").write_text("function run() { return 2; }\nmodule.exports = { run };\n")
    (srv / "runner.js").write_text(
        'const Cron = require("croner");\n'
        'const { run: runA } = require("./a");\n'
        'const { run: runB } = require("./b");\n'
        "const tableA = [{ jobFunc: runA }];\n"
        "const tableB = [{ jobFunc: runB }];\n"
        "function startA() { for (const job of tableA) { new Cron(job.jobFunc); } }\n"
        "function startB() { for (const job of tableB) { new Cron(job.jobFunc); } }\n"
        "function unrelated(job) { return Cron(job.jobFunc); }\n"
        "module.exports = { startA, startB, unrelated };\n"
    )
    (srv / "server.js").write_text(
        'const { startA, startB, unrelated } = require("./runner");\n'
        "(async () => { await startA(); await startB(); unrelated({}); })();\n"
    )
    chains_a = _index_and_reach(repo, tmp_path / "ca", "server.a.run")
    assert any(
        _chain_matches_query(c, "server/server.js:<async IIFE>", 2)
        and c["edges"][0]["callee"] == "server.runner.startA"
        for c in chains_a
    )
    chains_b = _index_and_reach(repo, tmp_path / "cb", "server.b.run")
    assert any(
        _chain_matches_query(c, "server/server.js:<async IIFE>", 2)
        and c["edges"][0]["callee"] == "server.runner.startB"
        for c in chains_b
    )
    for chains in (chains_a, chains_b):
        assert not any(
            any(e["caller"] == "server.runner.unrelated" for e in c.get("edges") or [])
            for c in chains
        )


def test_map_registry_dispatch_reach(tmp_path: Path) -> None:
    """Map registries with .set() and .get(k).method() resolve dynamic dispatch."""
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "map-registry"}\n')
    (src / "handlers.ts").write_text(
        "export class SmsHandler { run(): void {} }\n"
        "export class PushHandler { run(): void {} }\n"
    )
    (src / "app.ts").write_text(
        'import { Server } from "socket.io";\n'
        'import { SmsHandler, PushHandler } from "./handlers";\n'
        "const registry = new Map([['sms', new SmsHandler()]]);\n"
        "registry.set('push', new PushHandler());\n"
        "export function dispatch(kind: string): void { registry.get(kind).run(); }\n"
        "const io = new Server();\n"
        "io.on('connection', (socket) => {\n"
        "  socket.on('send', (k: string) => dispatch(k));\n});\n"
    )

    assert any(
        _chain_matches_query(c, "socket.io:send", 2)
        for c in _index_and_reach(repo, tmp_path / "m1", "src.handlers.SmsHandler.run")
    )
    assert any(
        _chain_matches_query(c, "socket.io:send", 2)
        for c in _index_and_reach(repo, tmp_path / "m2", "src.handlers.PushHandler.run")
    )


def test_chain_matches_query_colon_guards() -> None:
    """<file>:<symbol> queries must not match cross-file event routes or empty suffixes."""
    event_chain = {
        "edges": [{}],
        "entrypoint": {
            "kind": "event",
            "route_or_trigger": "foo",
            "file_path": "other/socket.js",
            "symbol_fqname": "other.socket.onFoo",
        },
    }
    assert not _chain_matches_query(event_chain, "server/server.js:foo", 1)
    assert _chain_matches_query(event_chain, "socket.io:foo", 1)

    empty_sym_chain = {
        "edges": [{}],
        "entrypoint": {
            "kind": "http",
            "route_or_trigger": "/health",
            "file_path": "server/server.js",
            "symbol_fqname": "",
        },
    }
    assert not _chain_matches_query(empty_sym_chain, "server/server.js:login", 1)
    assert not _chain_matches_query(empty_sym_chain, "server/server.js:", 1)
