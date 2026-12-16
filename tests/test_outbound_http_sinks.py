# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W2-9: server-side outbound HTTP ext:host:* sinks and api_call filtering."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _index_and_graph(repo: Path, tmp_path: Path) -> tuple[dict, list[tuple]]:
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        ep_rows = store.conn.execute(
            "SELECT kind, name, method, route_or_trigger, file_path FROM entrypoints"
        ).fetchall()
        graph = build_graph(store, repo)
    return graph, [tuple(r) for r in ep_rows]


def test_backend_absolute_url_becomes_ext_host_sink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "notification-providers" / "slack.js",
        (
            'const axios = require("axios");\n'
            "class Slack {\n"
            "  async send(msg) {\n"
            '    await axios.post("https://hooks.slack.com/services/T00/B00/XXX", { text: msg });\n'
            "  }\n"
            "}\n"
            "module.exports = Slack;\n"
        ),
    )
    _write(
        repo / "server" / "webhook.ts",
        (
            "export async function notify() {\n"
            '  await fetch("https://api.stripe.com/v1/charges", { method: "POST" });\n'
            "}\n"
        ),
    )
    _write(
        repo / "server" / "notifier.ts",
        (
            'import got from "got";\n'
            'import ky from "ky";\n'
            "export async function sendBoth() {\n"
            '  await got.post("https://api.pagerduty.com/v2/enqueue");\n'
            '  await ky.post("https://discord.com/api/webhooks/123");\n'
            "}\n"
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    api_calls = [r for r in ep_rows if r[0] == "api_call"]
    assert api_calls == [], f"expected no api_call entrypoints for backend URLs, got {api_calls}"

    fe_nodes = [n for n in graph.get("nodes", []) if n.get("kind") == "frontend_caller"]
    assert fe_nodes == [], f"expected no frontend_caller nodes, got {fe_nodes}"

    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    for host in ("hooks.slack.com", "api.stripe.com", "api.pagerduty.com", "discord.com"):
        assert f"ext:host:{host}" in sink_targets, f"missing ext:host:{host} in {sink_targets}"


def test_frontend_relative_url_kept_as_api_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "frontend" / "package.json",
        '{"name": "fe", "dependencies": {"react": "^18.0.0"}}\n',
    )
    _write(
        repo / "frontend" / "src" / "App.tsx",
        (
            'import React from "react";\n'
            'import axios from "axios";\n'
            "export async function loadUsers() {\n"
            '  await fetch("/api/users");\n'
            '  await axios.post("/api/orders", {});\n'
            '  await fetch("https://cdn.example.com/config.json");\n'
            "}\n"
        ),
    )
    _write(
        repo / "server" / "index.ts",
        (
            'import express from "express";\n'
            "const app = express();\n"
            'app.get("/api/users", (_req, res) => res.json([]));\n'
            'app.post("/api/orders", (_req, res) => res.json({}));\n'
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    api_routes = {r[3] for r in ep_rows if r[0] == "api_call"}
    assert api_routes == {"/api/users", "/api/orders"}

    fe_routes = {
        n["metadata"].get("route")
        for n in graph.get("nodes", [])
        if n.get("kind") == "frontend_caller"
    }
    assert fe_routes == {"/api/users", "/api/orders"}

    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    assert "ext:host:cdn.example.com" in sink_targets


def test_bare_axios_suppressed_and_no_bogus_route_or_trigger(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "notification-providers" / "webhook.js",
        (
            'const axios = require("axios");\n'
            "async function send(notification, data) {\n"
            "  return axios.post(notification.webhookURL, data);\n"
            "}\n"
            "module.exports = { send };\n"
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    bogus = [r for r in ep_rows if r[3] == "axios"]
    assert bogus == [], f"expected zero route_or_trigger='axios' rows, got {bogus}"

    fe_nodes = [n for n in graph.get("nodes", []) if n.get("kind") == "frontend_caller"]
    assert fe_nodes == []

    http_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e.get("target") == "ext:http"
    ]
    assert http_edges, "bare axios.post(var) in backend should retain ext:http sink edge"


def test_same_function_multiple_absolute_urls_and_module_const(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "multi.ts",
        (
            'import axios from "axios";\n'
            'const HOOK_URL = "https://hooks.slack.com/services/1";\n'
            "export async function dispatch() {\n"
            "  await axios.post(HOOK_URL, {});\n"
            '  await fetch("https://api.telegram.org/bot1/sendMessage");\n'
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    assert "ext:host:hooks.slack.com" in sink_targets
    assert "ext:host:api.telegram.org" in sink_targets


def test_non_frontend_relative_url_not_frontend_caller(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "internal.ts",
        (
            'import express from "express";\n'
            'import axios from "axios";\n'
            "const app = express();\n"
            'app.get("/health", (_req, res) => res.send("ok"));\n'
            "export function ping() {\n"
            '  return axios.get("/internal/ping");\n'
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    fe_nodes = [n for n in graph.get("nodes", []) if n.get("kind") == "frontend_caller"]
    assert fe_nodes == [], f"non-frontend unit must not emit frontend_caller, got {fe_nodes}"


def test_filtered_wrapper_caller_emits_no_dangling_edges(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "frontend" / "src" / "http.ts",
        (
            "export async function request(url: string) {\n"
            "  return fetch(url);\n"
            "}\n"
        ),
    )
    _write(
        repo / "frontend" / "src" / "App.tsx",
        (
            'import { request } from "./http";\n'
            "export async function loadExternal() {\n"
            '  return request("https://cdn.example.com/config.json");\n'
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    node_ids = {n["id"] for n in graph.get("nodes", [])}
    dangling = [
        e for e in graph.get("edges", []) if e["source"] not in node_ids or e["target"] not in node_ids
    ]
    assert dangling == [], f"expected no dangling edges, got {dangling}"


def test_global_fetch_variants_classify_as_ext_host(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "clients.ts",
        (
            "export async function callAll() {\n"
            '  await window.fetch("https://api.stripe.com/v1/charges");\n'
            '  await globalThis.fetch("https://api.github.com/user");\n'
            '  await self.fetch("https://slack.com/api/chat.postMessage");\n'
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    for host in ("api.stripe.com", "api.github.com", "slack.com"):
        assert f"ext:host:{host}" in sink_targets, f"missing ext:host:{host} in {sink_targets}"


def test_best_host_for_prefers_symbol_binding_over_unrelated_class_url(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "billing.ts",
        (
            'import axios from "axios";\n'
            "export class BillingClient {\n"
            '  baseUrl = "https://api.example.com";\n'
            "  async charge(payload: unknown) {\n"
            '    const url = "https://api.stripe.com/v1/charges";\n'
            "    return axios.post(url, payload);\n"
            "  }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    assert "ext:host:api.stripe.com" in sink_targets
    assert "ext:host:api.example.com" not in sink_targets


def test_python_self_fetch_not_classified_as_http_sink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "server" / "cache.py",
        (
            "class CacheClient:\n"
            "    def get_item(self, key: str):\n"
            "        return self.fetch(key)\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    http_edges = [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]
    assert http_edges == [], f"Python self.fetch must not emit http_request edge, got {http_edges}"
