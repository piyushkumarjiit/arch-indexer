# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for core query_reach and reach_bench CBV + inherited-method joins."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from arch_indexer.bench.reach_bench import benchmark_reach
from arch_indexer.cli import run_index
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.reach import query_reach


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
    relations: list[dict[str, Any]] | None = None,
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    repo.mkdir()
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_files(
            [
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
        if relations:
            store.insert_symbol_relations(relations)
    finally:
        store.close()
    return repo, db_path


def test_query_reach_joins_cbv_method_to_class_http_entrypoint(tmp_path: Path) -> None:
    repo, db_path = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.StripeWebhookView", "class", "billing/views.py", 10),
            _sym("billing.views.StripeWebhookView.post", "method", "billing/views.py", 15),
            _sym("billing.views.StripeWebhookView.get", "method", "billing/views.py", 25),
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
            },
            {
                "kind": "http",
                "name": "StripeWebhookView",
                "method": "GET",
                "route_or_trigger": "/api/billing/webhooks/stripe/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.StripeWebhookView",
            },
        ],
        call_edges=[
            {
                "caller_fqname": "billing.views.StripeWebhookView.post",
                "callee_fqname": "billing.views._apply_stripe_subscription",
                "file_path": "billing/views.py",
                "line": 18,
                "edge_kind": "direct",
            },
        ],
    )
    conn = sqlite3.connect(str(db_path))
    try:
        res = query_reach(conn, "_apply_stripe_subscription", repo=repo)
        assert res["count"] == 1
        ep = res["chains"][0]["entrypoint"]
        assert ep["method"] == "POST"
        assert ep["route_or_trigger"] == "/api/billing/webhooks/stripe/"
    finally:
        conn.close()

    bench = benchmark_reach(
        db_path,
        [
            {
                "id": "cbv-direct",
                "target_symbol": "_apply_stripe_subscription",
                "expected_entrypoint_path": "/api/billing/webhooks/stripe/",
                "min_hops": 1,
            }
        ],
        repo_dir=repo,
    )
    assert bench["passed"] is True
    assert bench["queries_passed"] == 1


def test_query_reach_and_bench_join_inherited_base_cbv_method_to_subclass_route(
    tmp_path: Path,
) -> None:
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
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"

    conn = sqlite3.connect(str(db_path))
    try:
        res = query_reach(conn, "cancel_stripe_billing", repo=repo)
        routes = {c["entrypoint"]["route_or_trigger"] for c in res["chains"]}
        assert "/api/account/{pk}/" in routes
        assert not any(r.startswith("/api/other-account/") for r in routes)
    finally:
        conn.close()

    bench = benchmark_reach(
        db_path,
        [
            {
                "id": "cbv-inherited",
                "target_symbol": "cancel_stripe_billing",
                "expected_entrypoint_path": "/api/account/{pk}/",
                "min_hops": 2,
            }
        ],
        repo_dir=repo,
    )
    assert bench["passed"] is True
    assert bench["queries_passed"] == 1


def test_query_reach_skips_inherited_join_when_subclass_overrides_method(
    tmp_path: Path,
) -> None:
    repo, db_path = _seed_store(
        tmp_path,
        symbols=[
            _sym("base.views.BaseViewSet", "class", "billing/views.py", 10),
            _sym("base.views.BaseViewSet.destroy", "method", "billing/views.py", 15),
            _sym("sub.views.SubViewSet", "class", "billing/views.py", 20),
            _sym("sub.views.SubViewSet.destroy", "method", "billing/views.py", 25),
            _sym("base.services.base_cleanup", "function", "billing/views.py", 30),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "SubViewSet",
                "method": "DELETE",
                "route_or_trigger": "/api/sub/",
                "file_path": "billing/views.py",
                "line": 20,
                "symbol_fqname": "sub.views.SubViewSet",
            }
        ],
        call_edges=[
            {
                "caller_fqname": "base.views.BaseViewSet.destroy",
                "callee_fqname": "base.services.base_cleanup",
                "file_path": "billing/views.py",
                "line": 18,
                "edge_kind": "direct",
            }
        ],
        relations=[
            {
                "source_fqname": "sub.views.SubViewSet",
                "target_fqname": "base.views.BaseViewSet",
                "kind": "extends",
                "file_path": "billing/views.py",
                "line": 20,
                "tier": "tree-sitter",
            }
        ],
    )
    conn = sqlite3.connect(str(db_path))
    try:
        res = query_reach(conn, "base_cleanup", repo=repo)
        assert res["count"] == 0
    finally:
        conn.close()


def test_query_reach_deduplicates_cbv_class_and_inherited_any_chains(tmp_path: Path) -> None:
    repo, db_path = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.BaseView", "class", "billing/views.py", 5),
            _sym("billing.views.BaseView.get", "method", "billing/views.py", 7),
            _sym("billing.views.BaseView.post", "method", "billing/views.py", 9),
            _sym("billing.views.SubView", "class", "billing/views.py", 15),
            _sym("billing.views.StripeWebhookView", "class", "billing/views.py", 25),
            _sym("billing.views.StripeWebhookView.post", "method", "billing/views.py", 27),
            _sym("billing.views.StripeWebhookView.get", "method", "billing/views.py", 29),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "StripeWebhookView",
                "method": "POST",
                "route_or_trigger": "/api/billing/webhooks/stripe/",
                "file_path": "billing/views.py",
                "line": 25,
                "symbol_fqname": "billing.views.StripeWebhookView",
            },
            {
                "kind": "http",
                "name": "StripeWebhookView",
                "method": "GET",
                "route_or_trigger": "/api/billing/webhooks/stripe/",
                "file_path": "billing/views.py",
                "line": 25,
                "symbol_fqname": "billing.views.StripeWebhookView",
            },
            {
                "kind": "http",
                "name": "SubView",
                "method": "ANY",
                "route_or_trigger": "/api/sub-any/",
                "file_path": "billing/views.py",
                "line": 15,
                "symbol_fqname": "billing.views.SubView",
            },
        ],
        call_edges=[],
        relations=[
            {
                "source_fqname": "billing.views.SubView",
                "target_fqname": "billing.views.BaseView",
                "kind": "extends",
                "file_path": "billing/views.py",
                "line": 15,
                "tier": "tree-sitter",
            }
        ],
    )
    conn = sqlite3.connect(str(db_path))
    try:
        webhook_res = query_reach(conn, "StripeWebhookView", repo=repo)
        assert webhook_res["count"] == 2
        assert {(c["entrypoint"]["method"], len(c["edges"])) for c in webhook_res["chains"]} == {
            ("POST", 0),
            ("GET", 0),
        }

        base_res = query_reach(conn, "BaseView", repo=repo)
        assert base_res["count"] == 1
        assert base_res["chains"][0]["entrypoint"]["route_or_trigger"] == "/api/sub-any/"
    finally:
        conn.close()


def test_query_reach_ignores_out_of_scope_exact_ep_when_joining_cbv(tmp_path: Path) -> None:
    repo, db_path = _seed_store(
        tmp_path,
        symbols=[
            _sym("billing.views.WebhookView", "class", "billing/views.py", 10),
            _sym("billing.views.WebhookView.post", "method", "billing/views.py", 12),
            _sym("billing.views.process_hook", "function", "billing/views.py", 20),
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "WebhookView",
                "method": "POST",
                "route_or_trigger": "/api/hook/",
                "file_path": "billing/views.py",
                "line": 10,
                "symbol_fqname": "billing.views.WebhookView",
            },
            {
                "kind": "http",
                "name": "WebhookView.post",
                "method": "POST",
                "route_or_trigger": "/test/hook/",
                "file_path": "tests/test_views.py",
                "line": 5,
                "symbol_fqname": "billing.views.WebhookView.post",
            },
        ],
        call_edges=[
            {
                "caller_fqname": "billing.views.WebhookView.post",
                "callee_fqname": "billing.views.process_hook",
                "file_path": "billing/views.py",
                "line": 14,
                "edge_kind": "direct",
            }
        ],
    )
    conn = sqlite3.connect(str(db_path))
    try:
        res = query_reach(conn, "process_hook", include_tests=False, repo=repo)
        assert res["count"] == 1
        assert res["chains"][0]["entrypoint"]["route_or_trigger"] == "/api/hook/"
    finally:
        conn.close()
