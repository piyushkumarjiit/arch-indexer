# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-A: CBV class-vs-method reach join and compact reach caller frontier."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers
from arch_indexer.mcp.compact_format import render_compact_reach


def _sym(fqname: str, kind: str, file_path: str, line: int) -> dict[str, Any]:
    return {
        "fqname": fqname,
        "name": fqname.rsplit(".", 1)[-1],
        "kind": kind,
        "file_path": file_path,
        "start_line": line,
        "end_line": line + 4,
        "start_col": 0,
        "end_col": 1,
        "body_sha256": f"sha-{fqname}",
    }


def _seed_store(
    tmp_path: Path,
    *,
    symbols: list[dict[str, Any]],
    entrypoints: list[dict[str, Any]],
    call_edges: list[dict[str, Any]],
    files: list[dict[str, Any]] | None = None,
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            files
            or [
                {
                    "path": "billing/views.py",
                    "module": "mod:billing",
                    "language": "python",
                    "sha256": "f1",
                    "line_count": 100,
                    "tier": "tree-sitter",
                }
            ]
        )
        store.insert_symbols(symbols)
        if entrypoints:
            store.insert_entrypoints(entrypoints)
        if call_edges:
            store.replace_call_edges(call_edges)
    finally:
        store.close()
    return repo, cache_dir


def test_reach_joins_cbv_method_to_class_http_entrypoint_matching_verb(tmp_path: Path) -> None:
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.StripeWebhookView", "class", "billing/views.py", 10),
            _sym("billing.views.StripeWebhookView.post", "method", "billing/views.py", 15),
            _sym("billing.views.StripeWebhookView.get", "method", "billing/views.py", 25),
            _sym("billing.views._handle_stripe_webhook_event", "function", "billing/views.py", 40),
            _sym("billing.views._apply_stripe_subscription", "function", "billing/views.py", 60),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "StripeWebhookView",
                "method": "POST",
                "route_or_trigger": "/api/billing/webhooks/stripe/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.StripeWebhookView",
                "auth_symbols_json": json.dumps(["stripe_sig_check"]),
                "auth_status": "protected",
                "auth_evidence": json.dumps(["billing/views.py:11"]),
            },
            {
                "kind": "http",
                "name": "StripeWebhookView",
                "method": "GET",
                "route_or_trigger": "/api/billing/webhooks/stripe/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.StripeWebhookView",
                "auth_status": "public",
                "auth_status_reason": "no_guard_decorator_found",
            },
        ],
        call_edges=[
            {
                "caller_fqname": "billing.views.StripeWebhookView.post",
                "callee_fqname": "billing.views._handle_stripe_webhook_event",
                "file_path": "billing/views.py",
                "line": 18,
                "edge_kind": "direct",
            },
            {
                "caller_fqname": "billing.views._handle_stripe_webhook_event",
                "callee_fqname": "billing.views._apply_stripe_subscription",
                "file_path": "billing/views.py",
                "line": 44,
                "edge_kind": "direct",
            },
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch(
            "reach",
            {"target": "_apply_stripe_subscription", "direction": "backward", "max_depth": 8},
        )
        assert res["found"] is True
        by_fq = {n["fqname"]: n for n in res["nodes"]}
        eps = by_fq["billing.views.StripeWebhookView.post"]["entrypoints"]
        assert len(eps) == 1
        assert eps[0]["method"] == "POST"
        assert eps[0]["route_or_trigger"] == "/api/billing/webhooks/stripe/"
        assert eps[0]["login_status"] == "protected"
        assert eps[0]["login_proof"] == "rule:python.login billing/views.py:11"

        compact = handlers.dispatch(
            "reach",
            {
                "target": "_apply_stripe_subscription",
                "direction": "backward",
                "max_depth": 8,
                "format": "compact",
            },
        )
        assert compact["route_count"] == 1
        assert "routes=1" in compact["text"]
        assert "POST /api/billing/webhooks/stripe/ | auth=protected(" in compact["text"]
        assert "StripeWebhookView.post @ billing/views.py:10" in compact["text"]
        assert (
            "-> views._handle_stripe_webhook_event -> views._apply_stripe_subscription"
            in (compact["text"])
        )
    finally:
        handlers.close()


@pytest.mark.parametrize(
    ("method_name", "expected_verb"),
    [
        ("get", "GET"),
        ("post", "POST"),
        ("put", "PUT"),
        ("patch", "PATCH"),
        ("delete", "DELETE"),
        ("list", "GET"),
        ("create", "POST"),
        ("retrieve", "GET"),
        ("update", "PUT"),
        ("partial_update", "PATCH"),
        ("destroy", "DELETE"),
    ],
)
def test_reach_joins_viewset_and_cbv_method_names_by_exact_verb(
    tmp_path: Path, method_name: str, expected_verb: str
) -> None:
    wrong_verb = "POST" if expected_verb == "GET" else "GET"
    method_fq = f"billing.views.ItemViewSet.{method_name}"
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.ItemViewSet", "class", "billing/views.py", 10),
            _sym(method_fq, "method", "billing/views.py", 15),
            _sym("billing.views.item_service", "function", "billing/views.py", 50),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "ItemViewSet",
                "method": expected_verb,
                "route_or_trigger": "/api/items/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.ItemViewSet",
                "auth_status": "protected",
            },
            {
                "kind": "http",
                "name": "ItemViewSet",
                "method": wrong_verb,
                "route_or_trigger": "/api/items/other/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.ItemViewSet",
                "auth_status": "public",
            },
        ],
        call_edges=[
            {
                "caller_fqname": method_fq,
                "callee_fqname": "billing.views.item_service",
                "file_path": "billing/views.py",
                "line": 18,
                "edge_kind": "direct",
            }
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch(
            "reach",
            {"target": "item_service", "direction": "backward", "max_depth": 4},
        )
        by_fq = {n["fqname"]: n for n in res["nodes"]}
        eps = by_fq[method_fq]["entrypoints"]
        assert [(e["method"], e["route_or_trigger"]) for e in eps] == [
            (expected_verb, "/api/items/")
        ]
    finally:
        handlers.close()


def test_reach_joins_cbv_method_to_any_http_entrypoint_and_skips_non_http(tmp_path: Path) -> None:
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.AnyView", "class", "billing/views.py", 10),
            _sym("billing.views.AnyView.patch", "method", "billing/views.py", 15),
            _sym("billing.views.do_patch", "function", "billing/views.py", 30),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "AnyView",
                "method": "ANY",
                "route_or_trigger": "/api/any/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.AnyView",
                "auth_status": "protected",
            },
            {
                "kind": "cron",
                "name": "AnyView",
                "method": "",
                "route_or_trigger": "0 * * * *",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.AnyView",
                "auth_status": "not_determined",
            },
        ],
        call_edges=[
            {
                "caller_fqname": "billing.views.AnyView.patch",
                "callee_fqname": "billing.views.do_patch",
                "file_path": "billing/views.py",
                "line": 18,
                "edge_kind": "direct",
            }
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("reach", {"target": "do_patch", "direction": "backward"})
        by_fq = {n["fqname"]: n for n in res["nodes"]}
        eps = by_fq["billing.views.AnyView.patch"]["entrypoints"]
        assert [(e["kind"], e["method"], e["route_or_trigger"]) for e in eps] == [
            ("http", "ANY", "/api/any/")
        ]
    finally:
        handlers.close()


def test_reach_cbv_no_fuzzy_match_and_no_duplicate_for_exact_method_entrypoint(
    tmp_path: Path,
) -> None:
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.HelperView", "class", "billing/views.py", 10),
            _sym("billing.views.HelperView.post_save", "method", "billing/views.py", 12),
            _sym("billing.views.HelperView.get_queryset", "method", "billing/views.py", 18),
            _sym("billing.views.target_helper", "function", "billing/views.py", 25),
            _sym("billing.views.mod_scope", "function", "billing/views.py", 30),
            _sym("billing.views.mod_scope.post", "function", "billing/views.py", 32),
            _sym("billing.views.target_fn", "function", "billing/views.py", 40),
            _sym("billing.views.ExactView", "class", "billing/views.py", 50),
            _sym("billing.views.ExactView.post", "method", "billing/views.py", 55),
            _sym("billing.views.target_exact", "function", "billing/views.py", 65),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "HelperView",
                "method": "POST",
                "route_or_trigger": "/api/hook/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.HelperView",
                "auth_status": "protected",
            },
            {
                "kind": "http",
                "name": "mod_scope",
                "method": "POST",
                "route_or_trigger": "/api/mod/",
                "file_path": "billing/views.py",
                "line": 30,
                "symbol_fqname": "billing.views.mod_scope",
                "auth_status": "protected",
            },
            {
                "kind": "http",
                "name": "ExactView",
                "method": "POST",
                "route_or_trigger": "/api/exact/class/",
                "file_path": "billing/views.py",
                "line": 50,
                "symbol_fqname": "billing.views.ExactView",
                "auth_status": "protected",
            },
            {
                "kind": "http",
                "name": "ExactView.post",
                "method": "POST",
                "route_or_trigger": "/api/exact/method/",
                "file_path": "billing/views.py",
                "line": 55,
                "symbol_fqname": "billing.views.ExactView.post",
                "auth_status": "protected",
            },
        ],
        call_edges=[
            {
                "caller_fqname": "billing.views.HelperView.post_save",
                "callee_fqname": "billing.views.target_helper",
                "file_path": "billing/views.py",
                "line": 14,
                "edge_kind": "direct",
            },
            {
                "caller_fqname": "billing.views.HelperView.get_queryset",
                "callee_fqname": "billing.views.target_helper",
                "file_path": "billing/views.py",
                "line": 20,
                "edge_kind": "direct",
            },
            {
                "caller_fqname": "billing.views.mod_scope.post",
                "callee_fqname": "billing.views.target_fn",
                "file_path": "billing/views.py",
                "line": 34,
                "edge_kind": "direct",
            },
            {
                "caller_fqname": "billing.views.ExactView.post",
                "callee_fqname": "billing.views.target_exact",
                "file_path": "billing/views.py",
                "line": 58,
                "edge_kind": "direct",
            },
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        r_helper = handlers.dispatch("reach", {"target": "target_helper", "direction": "backward"})
        by_fq_h = {n["fqname"]: n for n in r_helper["nodes"]}
        assert by_fq_h["billing.views.HelperView.post_save"]["entrypoints"] == []
        assert by_fq_h["billing.views.HelperView.get_queryset"]["entrypoints"] == []

        r_fn = handlers.dispatch("reach", {"target": "target_fn", "direction": "backward"})
        by_fq_f = {n["fqname"]: n for n in r_fn["nodes"]}
        assert by_fq_f["billing.views.mod_scope.post"]["entrypoints"] == []

        r_exact = handlers.dispatch("reach", {"target": "target_exact", "direction": "backward"})
        by_fq_e = {n["fqname"]: n for n in r_exact["nodes"]}
        eps = by_fq_e["billing.views.ExactView.post"]["entrypoints"]
        assert [e["route_or_trigger"] for e in eps] == ["/api/exact/method/"]
    finally:
        handlers.close()


def test_reach_cbv_join_legacy_db_without_auth_columns(tmp_path: Path) -> None:
    repo = tmp_path / "legacy_repo"
    cache_dir = tmp_path / "legacy_cache"
    repo.mkdir()
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_files(
            [
                {
                    "path": "src/views.py",
                    "module": "mod:views",
                    "language": "python",
                    "sha256": "f1",
                    "line_count": 20,
                    "tier": "tree-sitter",
                }
            ]
        )
        store.insert_symbols(
            [
                _sym("app.views.HookView", "class", "src/views.py", 1),
                _sym("app.views.HookView.post", "method", "src/views.py", 5),
                _sym("app.views.run_hook", "function", "src/views.py", 12),
            ]
        )
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "app.views.HookView.post",
                    "callee_fqname": "app.views.run_hook",
                    "file_path": "src/views.py",
                    "line": 7,
                    "edge_kind": "direct",
                }
            ]
        )
    finally:
        store.close()

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            DROP TABLE entrypoints;
            CREATE TABLE entrypoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL, name TEXT NOT NULL, method TEXT,
                route_or_trigger TEXT NOT NULL, file_path TEXT NOT NULL,
                line INTEGER NOT NULL, symbol_fqname TEXT
            );
            INSERT INTO entrypoints (
                kind, name, method, route_or_trigger, file_path, line, symbol_fqname
            )
            VALUES (
                'http', 'HookView', 'post', '/legacy/hook',
                'src/views.py', 1, 'app.views.HookView'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("reach", {"target": "run_hook", "direction": "backward"})
        by_fq = {n["fqname"]: n for n in res["nodes"]}
        ep = by_fq["app.views.HookView.post"]["entrypoints"][0]
        assert ep["method"] == "POST"
        assert ep["route_or_trigger"] == "/legacy/hook"
        assert ep["login_status"] == "not_determined"
    finally:
        handlers.close()


def test_reach_compact_lists_callers_when_no_http_route_maps(tmp_path: Path) -> None:
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("users.views.account.AccountViewSet.destroy", "method", "billing/views.py", 10),
            _sym("users.services.delete_user_account", "function", "billing/views.py", 20),
            _sym("billing.services.cancel_stripe_billing", "function", "billing/views.py", 30),
        ],
        entrypoints=[],
        call_edges=[
            {
                "caller_fqname": "users.views.account.AccountViewSet.destroy",
                "callee_fqname": "users.services.delete_user_account",
                "file_path": "billing/views.py",
                "line": 12,
                "edge_kind": "direct",
            },
            {
                "caller_fqname": "users.services.delete_user_account",
                "callee_fqname": "billing.services.cancel_stripe_billing",
                "file_path": "billing/views.py",
                "line": 22,
                "edge_kind": "direct",
            },
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch(
            "reach",
            {
                "target": "cancel_stripe_billing",
                "direction": "backward",
                "max_depth": 8,
                "format": "compact",
            },
        )
        assert res["found"] is True
        assert res["route_count"] == 0
        assert res["node_count"] == 3
        text = res["text"]
        assert "routes=0 nodes=3 edges=2" in text
        assert "# callers (no mapped HTTP route):" in text
        assert (
            "AccountViewSet.destroy -> services.delete_user_account -> "
            "services.cancel_stripe_billing"
        ) in text
        assert "(no reaching HTTP routes found" not in text
    finally:
        handlers.close()


def test_render_compact_reach_caller_frontier_cycle_forward_and_truncation() -> None:
    cycle_payload = {
        "target": "target_fn",
        "found": True,
        "direction": "backward",
        "max_depth": 4,
        "seeds": ["app.svc.target_fn"],
        "nodes": [
            {"fqname": "app.svc.target_fn", "depth": 0, "entrypoints": []},
            {"fqname": "app.svc.alpha", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.beta", "depth": 2, "entrypoints": []},
        ],
        "edges": [
            {"caller": "app.svc.alpha", "callee": "app.svc.target_fn"},
            {"caller": "app.svc.beta", "callee": "app.svc.alpha"},
            {"caller": "app.svc.alpha", "callee": "app.svc.beta"},
        ],
    }
    cycle_text = render_compact_reach(cycle_payload)["text"]
    assert "# callers (no mapped HTTP route):" in cycle_text
    assert "svc.beta" in cycle_text
    assert "svc.alpha" in cycle_text

    forward_payload = {
        "target": "entry_fn",
        "found": True,
        "direction": "forward",
        "max_depth": 4,
        "seeds": ["app.api.entry_fn"],
        "nodes": [
            {"fqname": "app.api.entry_fn", "depth": 0, "entrypoints": []},
            {"fqname": "app.svc.step_one", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.leaf_fn", "depth": 2, "entrypoints": []},
        ],
        "edges": [
            {"caller": "app.api.entry_fn", "callee": "app.svc.step_one"},
            {"caller": "app.svc.step_one", "callee": "app.svc.leaf_fn"},
        ],
    }
    forward_text = render_compact_reach(forward_payload)["text"]
    assert "# callees (no mapped HTTP route):" in forward_text
    assert "svc.leaf_fn <- svc.step_one <- api.entry_fn" in forward_text

    # Truncation over many callers respects max_tokens and keeps non_http header attached
    many_nodes = [{"fqname": "app.svc.target_fn", "depth": 0, "entrypoints": []}]
    many_edges = []
    for i in range(40):
        fq = f"app.very_long_package_name.sub_{i:02d}.Handler{i:02d}.post"
        many_nodes.append({"fqname": fq, "depth": 1, "entrypoints": []})
        many_edges.append({"caller": fq, "callee": "app.svc.target_fn"})
    many_nodes.append(
        {
            "fqname": "app.cli.sync_cmd",
            "depth": 1,
            "entrypoints": [
                {
                    "kind": "cli",
                    "method": "",
                    "route_or_trigger": "sync",
                    "file_line": "app/cli.py:10",
                }
            ],
        }
    )
    trunc_text = render_compact_reach(
        {
            "target": "target_fn",
            "found": True,
            "direction": "backward",
            "max_depth": 4,
            "seeds": ["app.svc.target_fn"],
            "nodes": many_nodes,
            "edges": many_edges,
        },
        max_tokens=200,
    )["text"]
    assert "# callers (no mapped HTTP route):" in trunc_text
    assert "items omitted to fit max_tokens=200" in trunc_text
    assert "# non_http:" not in trunc_text


def test_render_compact_reach_preserves_cyclic_and_boundary_branches_alongside_frontier() -> None:
    backward_payload = {
        "target": "target_fn",
        "found": True,
        "direction": "backward",
        "max_depth": 4,
        "seeds": ["app.svc.target_fn"],
        "nodes": [
            {"fqname": "app.svc.target_fn", "depth": 0, "entrypoints": []},
            {"fqname": "app.svc.clean_caller", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.self_loop", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.cycle_a", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.cycle_b", "depth": 2, "entrypoints": []},
            {"fqname": "app.svc.seed_callee", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.limit_edge", "depth": 1, "entrypoints": []},
        ],
        "edges": [
            {"caller": "app.svc.clean_caller", "callee": "app.svc.target_fn"},
            {"caller": "app.svc.self_loop", "callee": "app.svc.target_fn"},
            {"caller": "app.svc.self_loop", "callee": "app.svc.self_loop"},
            {"caller": "app.svc.cycle_a", "callee": "app.svc.target_fn"},
            {"caller": "app.svc.cycle_b", "callee": "app.svc.cycle_a"},
            {"caller": "app.svc.cycle_a", "callee": "app.svc.cycle_b"},
            {"caller": "app.svc.seed_callee", "callee": "app.svc.target_fn"},
            {"caller": "app.svc.target_fn", "callee": "app.svc.seed_callee"},
            {"caller": "app.svc.limit_edge", "callee": "app.svc.target_fn"},
            {"caller": "app.svc.omitted_caller", "callee": "app.svc.limit_edge"},
        ],
    }
    backward_text = render_compact_reach(backward_payload)["text"]
    for name in ("clean_caller", "self_loop", "cycle_a", "cycle_b", "seed_callee", "limit_edge"):
        assert f"svc.{name}" in backward_text

    forward_payload = {
        "target": "entry_fn",
        "found": True,
        "direction": "forward",
        "max_depth": 4,
        "seeds": ["app.api.entry_fn"],
        "nodes": [
            {"fqname": "app.api.entry_fn", "depth": 0, "entrypoints": []},
            {"fqname": "app.svc.clean_leaf", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.self_loop", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.cycle_a", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.cycle_b", "depth": 2, "entrypoints": []},
            {"fqname": "app.svc.seed_caller", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.limit_edge", "depth": 1, "entrypoints": []},
        ],
        "edges": [
            {"caller": "app.api.entry_fn", "callee": "app.svc.clean_leaf"},
            {"caller": "app.api.entry_fn", "callee": "app.svc.self_loop"},
            {"caller": "app.svc.self_loop", "callee": "app.svc.self_loop"},
            {"caller": "app.api.entry_fn", "callee": "app.svc.cycle_a"},
            {"caller": "app.svc.cycle_a", "callee": "app.svc.cycle_b"},
            {"caller": "app.svc.cycle_b", "callee": "app.svc.cycle_a"},
            {"caller": "app.api.entry_fn", "callee": "app.svc.seed_caller"},
            {"caller": "app.svc.seed_caller", "callee": "app.api.entry_fn"},
            {"caller": "app.api.entry_fn", "callee": "app.svc.limit_edge"},
            {"caller": "app.svc.limit_edge", "callee": "app.svc.omitted_callee"},
        ],
    }
    forward_text = render_compact_reach(forward_payload)["text"]
    for name in ("clean_leaf", "self_loop", "cycle_a", "cycle_b", "seed_caller", "limit_edge"):
        assert f"svc.{name}" in forward_text

    both_payload = {
        "target": "mid_fn",
        "found": True,
        "direction": "both",
        "max_depth": 4,
        "seeds": ["app.svc.mid_fn"],
        "nodes": [
            {"fqname": "app.svc.mid_fn", "depth": 0, "entrypoints": []},
            {"fqname": "app.svc.up_mid", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.up_leaf", "depth": 2, "entrypoints": []},
            {"fqname": "app.svc.down_mid", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.down_leaf", "depth": 2, "entrypoints": []},
            {"fqname": "app.svc.self_loop", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.cycle_a", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.cycle_b", "depth": 2, "entrypoints": []},
            {"fqname": "app.svc.bidir_seed", "depth": 1, "entrypoints": []},
            {"fqname": "app.svc.limit_edge", "depth": 1, "entrypoints": []},
        ],
        "edges": [
            {"caller": "app.svc.up_leaf", "callee": "app.svc.up_mid"},
            {"caller": "app.svc.up_mid", "callee": "app.svc.mid_fn"},
            {"caller": "app.svc.mid_fn", "callee": "app.svc.down_mid"},
            {"caller": "app.svc.down_mid", "callee": "app.svc.down_leaf"},
            {"caller": "app.svc.mid_fn", "callee": "app.svc.self_loop"},
            {"caller": "app.svc.self_loop", "callee": "app.svc.self_loop"},
            {"caller": "app.svc.mid_fn", "callee": "app.svc.cycle_a"},
            {"caller": "app.svc.cycle_a", "callee": "app.svc.cycle_b"},
            {"caller": "app.svc.cycle_b", "callee": "app.svc.cycle_a"},
            {"caller": "app.svc.mid_fn", "callee": "app.svc.bidir_seed"},
            {"caller": "app.svc.bidir_seed", "callee": "app.svc.mid_fn"},
            {"caller": "app.svc.mid_fn", "callee": "app.svc.limit_edge"},
            {"caller": "app.svc.limit_edge", "callee": "app.svc.omitted_node"},
        ],
    }
    both_text = render_compact_reach(both_payload)["text"]
    for name in (
        "up_leaf",
        "up_mid",
        "down_mid",
        "down_leaf",
        "self_loop",
        "cycle_a",
        "cycle_b",
        "bidir_seed",
        "limit_edge",
    ):
        assert f"svc.{name}" in both_text
    assert "svc.up_mid -> svc.mid_fn" in both_text
    assert not any(line.startswith("svc.up_mid ->") for line in both_text.splitlines())
    assert not any(line.startswith("svc.down_mid <-") for line in both_text.splitlines())


def test_reach_joins_inherited_base_method_to_subclass_drf_router_entrypoint(
    tmp_path: Path,
) -> None:
    from arch_indexer.cli import run_index

    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    files = {
        "users/__init__.py": "",
        "users/services/__init__.py": "",
        "users/services/account_deletion.py": (
            "def cancel_stripe_billing(user_id):\n"
            "    return {'cancelled': user_id}\n\n"
            "def delete_user_account(user_id):\n"
            "    return cancel_stripe_billing(user_id)\n"
        ),
        "users/views/__init__.py": "",
        "users/views/account.py": (
            "from rest_framework import viewsets\n"
            "from users.services.account_deletion import delete_user_account\n\n"
            "class AccountViewSet(viewsets.GenericViewSet):\n"
            "    def destroy(self, request, *args, **kwargs):\n"
            "        return delete_user_account(request.user.id)\n"
        ),
        "cloud/__init__.py": "",
        "cloud/views.py": (
            "from users.views.account import AccountViewSet as BaseAccountViewSet\n\n"
            "class AccountViewSet(BaseAccountViewSet):\n"
            "    def retrieve(self, request, *args, **kwargs):\n"
            "        return {'ok': True}\n"
        ),
        "other/__init__.py": "",
        "other/views.py": (
            "from rest_framework import viewsets\n\n"
            "class AccountViewSet(viewsets.GenericViewSet):\n"
            "    def destroy(self, request, *args, **kwargs):\n"
            "        return {'unrelated': True}\n"
        ),
        "main/__init__.py": "",
        "main/urls.py": (
            "from django.urls import include, path\n"
            "from rest_framework.routers import DefaultRouter\n"
            "from cloud.views import AccountViewSet\n"
            "from other.views import AccountViewSet as OtherAccountViewSet\n\n"
            "router = DefaultRouter()\n"
            'router.register(r"account", AccountViewSet, basename="account")\n'
            'router.register(r"other-account", OtherAccountViewSet, basename="other-account")\n'
            'urlpatterns = [path("api/", include(router.urls))]\n'
        ),
    }
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        compact = handlers.dispatch(
            "reach",
            {
                "target": "cancel_stripe_billing",
                "direction": "backward",
                "max_depth": 8,
                "format": "compact",
            },
        )
        assert compact["route_count"] > 0
        assert "DELETE /api/account/" in compact["text"]
        assert "/api/other-account/" not in compact["text"]
    finally:
        handlers.close()


def test_reach_does_not_join_unrelated_same_named_class(tmp_path: Path) -> None:
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("users.views.AccountViewSet", "class", "users/views.py", 10),
            _sym("users.views.AccountViewSet.destroy", "method", "users/views.py", 15),
            _sym("users.services.cancel_stripe_billing", "function", "users/services.py", 30),
            _sym("other.views.AccountViewSet", "class", "other/views.py", 10),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "AccountViewSet",
                "method": "DELETE",
                "route_or_trigger": "/api/other-account/",
                "file_path": "other/views.py",
                "line": 10,
                "symbol_fqname": "other.views.AccountViewSet",
                "auth_status": "protected",
            }
        ],
        call_edges=[
            {
                "caller_fqname": "users.views.AccountViewSet.destroy",
                "callee_fqname": "users.services.cancel_stripe_billing",
                "file_path": "users/views.py",
                "line": 18,
                "edge_kind": "direct",
            }
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        compact = handlers.dispatch(
            "reach",
            {
                "target": "cancel_stripe_billing",
                "direction": "backward",
                "max_depth": 8,
                "format": "compact",
            },
        )
        assert compact["route_count"] == 0
        assert "/api/other-account/" not in compact["text"]
    finally:
        handlers.close()


def test_reach_skips_inherited_join_when_subclass_overrides_method(tmp_path: Path) -> None:
    repo, cache_dir = _seed_store(
        tmp_path,
        symbols=[
            _sym("base.views.BaseViewSet", "class", "base/views.py", 10),
            _sym("base.views.BaseViewSet.destroy", "method", "base/views.py", 15),
            _sym("sub.views.SubViewSet", "class", "sub/views.py", 10),
            _sym("sub.views.SubViewSet.destroy", "method", "sub/views.py", 15),
            _sym("base.services.base_cleanup", "function", "base/services.py", 30),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "SubViewSet",
                "method": "DELETE",
                "route_or_trigger": "/api/sub/",
                "file_path": "sub/views.py",
                "line": 10,
                "symbol_fqname": "sub.views.SubViewSet",
                "auth_status": "protected",
            }
        ],
        call_edges=[
            {
                "caller_fqname": "base.views.BaseViewSet.destroy",
                "callee_fqname": "base.services.base_cleanup",
                "file_path": "base/views.py",
                "line": 18,
                "edge_kind": "direct",
            }
        ],
    )
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_symbol_relations(
            [
                {
                    "source_fqname": "sub.views.SubViewSet",
                    "target_fqname": "base.views.BaseViewSet",
                    "kind": "extends",
                    "file_path": "sub/views.py",
                    "line": 10,
                    "tier": "tree-sitter",
                }
            ]
        )
    finally:
        store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        compact = handlers.dispatch(
            "reach",
            {
                "target": "base_cleanup",
                "direction": "backward",
                "max_depth": 8,
                "format": "compact",
            },
        )
        assert compact["route_count"] == 0
    finally:
        handlers.close()
