# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for FastAPI SecurityBase auth and --ai-audit security/auth hygiene."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.cli import EXIT_OK, main
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _init_repo_with_files(tmp_path: Path, name: str, files: dict[str, str]) -> tuple[Path, Path]:
    repo = tmp_path / name
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = tmp_path / f"{name}-cache"
    return repo, cache_dir


def test_security_base_subclass_marks_route_protected(tmp_path: Path) -> None:
    repo, cache_dir = _init_repo_with_files(
        tmp_path,
        "secbase_repo",
        {
            "app.py": (
                "from fastapi import Depends, FastAPI\n"
                "from fastapi.security.base import SecurityBase\n\n"
                "app = FastAPI()\n\n"
                "class CustomCookieAuth(SecurityBase):\n"
                "    pass\n\n"
                "auth = CustomCookieAuth()\n\n"
                "async def current_user(t=Depends(auth)):\n"
                "    return t\n\n"
                "@app.post('/items')\n"
                "async def create_item(u=Depends(current_user)):\n"
                "    return {'ok': True}\n"
            ),
        },
    )

    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        eps = list_entrypoints(store.conn, kind="http")
    post_items = [e for e in eps if e["route_or_trigger"] == "/items" and e["method"] == "POST"]
    assert len(post_items) == 1
    assert json.loads(post_items[0]["auth_symbols_json"]) != []


def test_unprotected_mutating_routes_sibling_rule_and_allowlist(tmp_path: Path) -> None:
    repo, cache_dir = _init_repo_with_files(
        tmp_path,
        "sibling_repo",
        {
            "routes.py": (
                "from fastapi import Depends, FastAPI\n"
                "from fastapi.security import HTTPBearer\n\n"
                "app = FastAPI()\n"
                "bearer = HTTPBearer()\n\n"
                "async def require_user(t=Depends(bearer)):\n"
                "    return t\n\n"
                "@app.get('/items')\n"
                "async def list_items(u=Depends(require_user)):\n"
                "    return []\n\n"
                "@app.post('/items')\n"
                "async def create_item(u=Depends(require_user)):\n"
                "    return {}\n\n"
                "@app.post('/admin/reset')\n"
                "async def reset_admin():\n"
                "    return {'reset': True}\n\n"
                "@app.post('/login')\n"
                "async def login():\n"
                "    return {'token': 'x'}\n\n"
                "@app.get('/public')\n"
                "async def public_info():\n"
                "    return {'ok': True}\n"
            ),
        },
    )

    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    audit = run_ai_audit(graph, repo, cache_dir=cache_dir)

    flagged = audit["unprotected_mutating_routes"]
    assert [(r["method"], r["route"], r["file"]) for r in flagged] == [
        ("POST", "/admin/reset", "routes.py")
    ]
    assert flagged[0]["protected_siblings"] == 2
    assert audit["summary"]["unprotected_mutating_routes"] == 1


def test_zero_protected_siblings_suppresses_unprotected_mutating_routes(tmp_path: Path) -> None:
    repo, cache_dir = _init_repo_with_files(
        tmp_path,
        "dev_server_repo",
        {
            "server.py": (
                "from fastapi import FastAPI\n\n"
                "app = FastAPI()\n\n"
                "@app.get('/api/status')\n"
                "async def status():\n"
                "    return {'ok': True}\n\n"
                "@app.post('/api/export')\n"
                "async def export_data():\n"
                "    return {'exported': True}\n"
            ),
        },
    )

    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    audit = run_ai_audit(graph, repo, cache_dir=cache_dir)

    assert audit["unprotected_mutating_routes"] == []
    assert audit["summary"]["unprotected_mutating_routes"] == 0


def test_potential_secrets_detection_redaction_and_exclusions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    stripe_pub = "pk_live_" + "1234567890abcdef1234"
    gh_test_token = "ghp_" + "abcdefghijklmnopqrstuvwxyz1234"
    pem_begin = "-----BEGIN " + "PRIVATE KEY-----"
    pem_end = "-----END " + "PRIVATE KEY-----"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEF" + "AASCBKcwggSjAgEAAoIBAQC7"

    repo, cache_dir = _init_repo_with_files(
        tmp_path,
        "secrets_repo",
        {
            "src/config.py": (
                f'AWS_KEY = "{aws_key}"\n'
                f'STRIPE_PUB = "{stripe_pub}"\n'
                "PRIVATE_KEY = '''\n"
                f"{pem_begin}\n"
                f"{pem_body}\n"
                f"{pem_end}\n"
                "'''\n"
            ),
            "tests/test_auth.py": f'TEST_TOKEN = "{gh_test_token}"\n',
        },
    )

    run_index(repo, offline=True, force_full=True, include_tests=True, cache_dir=cache_dir)
    capsys.readouterr()
    # Clean graph with valid architecture so check-arch exits 0
    graph: dict[str, Any] = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    graph["modules"] = [m for m in graph.get("modules", []) if m.get("id") == "mod:src"]
    (repo / "docs" / "graph.json").write_text(json.dumps(graph), encoding="utf-8")

    rc_json = main(
        [
            "check-arch",
            str(repo),
            "--ai-audit",
            "--format",
            "json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    json_out = capsys.readouterr().out
    assert rc_json == EXIT_OK
    payload = json.loads(json_out)
    assert payload["valid"] is True

    secrets_found = payload["ai_audit"]["potential_secrets"]
    assert secrets_found == [
        {"file": "src/config.py", "line": 1, "kind": "aws_access_key"},
        {"file": "src/config.py", "line": 4, "kind": "private_key"},
    ]
    assert payload["ai_audit"]["summary"]["potential_secrets"] == 2

    # Ensure zero secret literals leak into JSON output
    for literal in (aws_key, stripe_pub, gh_test_token, pem_body):
        assert literal not in json_out

    # Ensure CLI text output also redacts secret literals and exits 0
    rc_text = main(["check-arch", str(repo), "--ai-audit", "--cache-dir", str(cache_dir)])
    text_out = capsys.readouterr().out
    assert rc_text == EXIT_OK
    assert "POTENTIAL_SECRET (advisory): aws_access_key (src/config.py:1)" in text_out
    assert "POTENTIAL_SECRET (advisory): private_key (src/config.py:4)" in text_out
    for literal in (aws_key, stripe_pub, gh_test_token, pem_body):
        assert literal not in text_out


def test_public_password_reset_and_recovery_allowlist_precision(tmp_path: Path) -> None:
    """Password-reset/recovery compound segments and adjacent pairs are allowlisted without
    exempting /admin/reset, password-change routes, or unrelated compound suffixes."""
    repo, cache_dir = _init_repo_with_files(
        tmp_path,
        "reset_allowlist_repo",
        {
            "routes.py": (
                "from fastapi import Depends, FastAPI\n"
                "from fastapi.security import HTTPBearer\n\n"
                "app = FastAPI()\n"
                "bearer = HTTPBearer()\n\n"
                "@app.get('/api/v1/items')\n"
                "async def list_items(t=Depends(bearer)):\n"
                "    return []\n\n"
                "@app.post('/api/v1/reset-password/')\n"
                "async def reset_password():\n"
                "    return {}\n\n"
                "@app.post('/api/v1/password-recovery/{email}')\n"
                "async def password_recovery(email: str):\n"
                "    return {}\n\n"
                "@app.post('/reset_password')\n"
                "async def reset_password_snake():\n"
                "    return {}\n\n"
                "@app.post('/api/forgotPassword')\n"
                "async def forgot_password_camel():\n"
                "    return {}\n\n"
                "@app.post('/accounts/password/reset/')\n"
                "async def accounts_password_reset():\n"
                "    return {}\n\n"
                "@app.post('/admin/reset')\n"
                "async def admin_reset():\n"
                "    return {}\n\n"
                "@app.patch('/api/v1/users/me/password')\n"
                "async def change_own_password():\n"
                "    return {}\n\n"
                "@app.post('/api/v1/users/{id}/change-password')\n"
                "async def admin_change_password(id: str):\n"
                "    return {}\n\n"
                "@app.post('/api/v1/password-recovery-html-content/{email}')\n"
                "async def password_recovery_html(email: str):\n"
                "    return {}\n"
            ),
        },
    )

    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    audit = run_ai_audit(graph, repo, cache_dir=cache_dir)

    flagged = {(r["method"], r["route"]) for r in audit["unprotected_mutating_routes"]}
    assert flagged == {
        ("POST", "/admin/reset"),
        ("PATCH", "/api/v1/users/me/password"),
        ("POST", "/api/v1/users/{id}/change-password"),
        ("POST", "/api/v1/password-recovery-html-content/{email}"),
    }
