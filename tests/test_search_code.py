# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Step 5b local SQLite FTS5/BM25 code search (index, CLI, and MCP)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_OK, main
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.mcp.handlers import McpToolError, ReadOnlyMcpHandlers
from arch_indexer.mcp.server import McpStdioServer
from arch_indexer.search import search_code, split_identifier


def _make_fixture_repo(root: Path) -> Path:
    (root / "app" / "payments").mkdir(parents=True)
    (root / "app" / "auth").mkdir(parents=True)
    (root / "tests").mkdir(parents=True)

    (root / "app" / "__init__.py").write_text("", encoding="utf-8")
    (root / "app" / "payments" / "__init__.py").write_text("", encoding="utf-8")
    (root / "app" / "payments" / "gateway.py").write_text(
        '"""Payment gateway integration module."""\n'
        "\n"
        "class OrderPaymentGateway:\n"
        '    """Handles credit card settlement and idempotent charge retries."""\n'
        "\n"
        "    def verify_webhook_signature(self, payload: bytes, sig: str) -> bool:\n"
        '        """Validate HMAC webhook signature from payment provider."""\n'
        "        # Compare constant-time digest to prevent timing side-channel\n"
        "        return bool(payload and sig)\n",
        encoding="utf-8",
    )
    (root / "app" / "auth" / "tokens.py").write_text(
        "# Rotate ephemeral session tokens every 15 minutes\n"
        "def issue_refresh_token(user_id: str) -> str:\n"
        '    """Mint a signed refresh token for an authenticated user."""\n'
        "    return user_id\n",
        encoding="utf-8",
    )
    (root / "app" / "auth" / "notes.ts").write_text(
        "// Verify bearer JWT audience and issuer claims\n"
        "export function validateJwtClaims(token: string): boolean {\n"
        "  return token.length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_gateway.py").write_text(
        "def test_webhook_signature_smoke():\n"
        '    """Test-only webhook signature helper."""\n'
        "    assert True\n",
        encoding="utf-8",
    )
    return root


def test_search_ranking_and_citations_on_fixture_repo(tmp_path: Path) -> None:
    repo = _make_fixture_repo(tmp_path / "repo")
    cache_dir = tmp_path / "cache"
    docs_dir = str(tmp_path / "docs")
    rc = run_index(
        repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True, include_tests=True
    )
    assert rc in (EXIT_OK, EXIT_DELTA_DETECTED)

    store = IndexStore(RepoCachePaths.from_repo(repo, cache_dir).index_db, read_only=True)
    try:
        # 1. Symbol name match ranks first and cites exact file:line
        res_sym = search_code(store.conn, "webhook signature")
        assert res_sym["count"] >= 1
        top = res_sym["results"][0]
        assert top["symbol"] == "verify_webhook_signature"
        assert top["file_path"] == "app/payments/gateway.py"
        assert top["line"] == 6
        assert top["location"] == "app/payments/gateway.py:6"

        # 2. CamelCase symbol matches natural-language query
        res_camel = search_code(store.conn, "order payment gateway")
        assert res_camel["count"] >= 1
        assert res_camel["results"][0]["symbol"] == "OrderPaymentGateway"
        assert res_camel["results"][0]["location"] == "app/payments/gateway.py:3"

        # 3. Docstring match
        res_doc = search_code(store.conn, "idempotent charge retries")
        assert res_doc["count"] >= 1
        assert res_doc["results"][0]["symbol"] == "OrderPaymentGateway"

        # 4. Inline comment match (Python and TypeScript)
        res_py_comment = search_code(store.conn, "timing side-channel", kind="comment")
        assert res_py_comment["count"] == 1
        assert res_py_comment["results"][0]["location"] == "app/payments/gateway.py:8"

        res_ts_comment = search_code(store.conn, "audience issuer claims", kind="comment")
        assert res_ts_comment["count"] == 1
        assert res_ts_comment["results"][0]["location"] == "app/auth/notes.ts:1"

        # 5. File path match
        res_file = search_code(store.conn, "tokens.py", kind="file")
        assert res_file["count"] == 1
        assert res_file["results"][0]["location"] == "app/auth/tokens.py:1"

        # 6. Test files excluded by default, included when include_tests=True
        default_hits = [r["file_path"] for r in res_sym["results"]]
        assert "tests/test_gateway.py" not in default_hits
        with_tests = search_code(store.conn, "webhook signature", include_tests=True)
        assert any(r["file_path"] == "tests/test_gateway.py" for r in with_tests["results"])

        # 7. Adversarial punctuation queries do not raise FTS5 syntax errors
        bad = search_code(store.conn, 'webhook* AND (signature) : "test"?')
        assert bad["count"] >= 1
        empty = search_code(store.conn, "   ???   ")
        assert empty["count"] == 0 and empty["results"] == []
    finally:
        store.close()


def test_search_determinism_and_incremental_updates(tmp_path: Path) -> None:
    repo1 = _make_fixture_repo(tmp_path / "repo1")
    repo2 = _make_fixture_repo(tmp_path / "repo2")
    cache1 = tmp_path / "cache1"
    cache2 = tmp_path / "cache2"

    assert run_index(
        repo1, cache_dir=cache1, docs_dir=str(tmp_path / "docs1"), tier2_only=True
    ) in (EXIT_OK, EXIT_DELTA_DETECTED)
    assert run_index(
        repo2, cache_dir=cache2, docs_dir=str(tmp_path / "docs2"), tier2_only=True
    ) in (EXIT_OK, EXIT_DELTA_DETECTED)

    s1 = IndexStore(RepoCachePaths.from_repo(repo1, cache1).index_db, read_only=True)
    s2 = IndexStore(RepoCachePaths.from_repo(repo2, cache2).index_db, read_only=True)
    try:
        r1 = search_code(s1.conn, "refresh token")
        r2 = search_code(s2.conn, "refresh token")
        assert r1 == r2
    finally:
        s1.close()
        s2.close()

    # Modify a file and delete another, then incrementally re-index repo1
    (repo1 / "app" / "auth" / "tokens.py").write_text(
        "# Newly added hardware security key check\n"
        "def verify_fido2_assertion(cred_id: str) -> bool:\n"
        "    return bool(cred_id)\n",
        encoding="utf-8",
    )
    (repo1 / "app" / "auth" / "notes.ts").unlink()
    assert run_index(
        repo1, cache_dir=cache1, docs_dir=str(tmp_path / "docs1"), tier2_only=True
    ) in (0, 2)

    s1_after = IndexStore(RepoCachePaths.from_repo(repo1, cache1).index_db, read_only=True)
    try:
        assert search_code(s1_after.conn, "fido2 assertion")["count"] >= 1
        assert search_code(s1_after.conn, "mint signed refresh")["count"] == 0
        assert search_code(s1_after.conn, "audience issuer claims")["count"] == 0
        assert not any(
            r["file_path"] == "app/auth/notes.ts"
            for r in search_code(s1_after.conn, "validateJwtClaims")["results"]
        )
    finally:
        s1_after.close()


def test_cli_and_mcp_search_code(tmp_path: Path, capsys) -> None:
    repo = _make_fixture_repo(tmp_path / "repo")
    cache_dir = tmp_path / "cache"
    docs_dir = str(tmp_path / "docs")
    assert run_index(repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True) in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )

    capsys.readouterr()

    # CLI --json
    rc_json = main(
        [
            "query",
            str(repo),
            "search",
            "webhook signature",
            "--limit",
            "5",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc_json == EXIT_OK
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["count"] >= 1
    assert cli_payload["results"][0]["location"] == "app/payments/gateway.py:6"

    # CLI text output
    rc_txt = main(
        [
            "query",
            str(repo),
            "search",
            "webhook signature",
            "--limit",
            "3",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc_txt == EXIT_OK
    txt_out = capsys.readouterr().out
    assert "app/payments/gateway.py:6" in txt_out

    # MCP ReadOnlyMcpHandlers + McpStdioServer
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, docs_dir=str(docs_dir))
    try:
        res = handlers.dispatch("search_code", {"query": "refresh token", "limit": 5})
        assert res["found"] is True
        assert res["results"][0]["location"] == "app/auth/tokens.py:2"

        try:
            handlers.dispatch("search_code", {"query": ""})
        except McpToolError:
            pass
        else:
            raise AssertionError("expected McpToolError for empty query")

        srv = McpStdioServer(handlers)
        rpc = srv.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "search_code",
                        "arguments": {"query": "validateJwtClaims", "limit": 3},
                    },
                }
            )
        )
        assert rpc is not None
        rpc_res = rpc["result"]
        assert rpc_res["isError"] is False
        rpc_payload = json.loads(rpc_res["content"][0]["text"])
        assert rpc_payload["found"] is True
        assert rpc_payload["results"][0]["location"] == "app/auth/notes.ts:2"
    finally:
        handlers.close()


def test_v2_upgrade_without_fts_table_rebuilds_fts_on_incremental_index(tmp_path: Path) -> None:
    repo = _make_fixture_repo(tmp_path / "repo")
    cache_dir = tmp_path / "cache"
    docs_dir = str(tmp_path / "docs")
    assert run_index(repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True) in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )

    db_path = RepoCachePaths.from_repo(repo, cache_dir).index_db
    with IndexStore(db_path) as store, store.conn:
        store.conn.execute("DROP TABLE code_search_fts")

    assert run_index(repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True) in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )

    with IndexStore(db_path, read_only=True) as store:
        res = search_code(store.conn, "webhook signature")
        assert res["count"] >= 1
        assert res["results"][0]["symbol"] == "verify_webhook_signature"


def test_camel_case_acronym_splitting_and_search(tmp_path: Path) -> None:
    assert split_identifier("getHTTPResponse") == "getHTTPResponse get HTTP Response"
    assert split_identifier("parseJSONString") == "parseJSONString parse JSON String"

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "http_client.py").write_text(
        "def getHTTPResponse(url: str) -> str:\n"
        "    return url\n\n"
        "def parseJSONString(raw: str) -> dict:\n"
        "    return {}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    docs_dir = str(tmp_path / "docs")
    assert run_index(repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True) in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )

    with IndexStore(RepoCachePaths.from_repo(repo, cache_dir).index_db, read_only=True) as store:
        http_res = search_code(store.conn, "http response")
        assert http_res["count"] >= 1
        assert http_res["results"][0]["symbol"] == "getHTTPResponse"

        json_res = search_code(store.conn, "json string")
        assert json_res["count"] >= 1
        assert json_res["results"][0]["symbol"] == "parseJSONString"


def test_search_does_not_truncate_behind_many_filtered_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    with IndexStore(db_path) as store:
        fts_rows = [
            (
                f"tests/test_mod_{i}.py",
                "common_helper",
                "common helper",
                "function",
                f"tests.test_mod_{i}.common_helper",
                i + 1,
            )
            for i in range(150)
        ]
        fts_rows.append(
            (
                "app/common_router.py",
                "common_router.py common",
                "common",
                "file",
                "",
                1,
            )
        )
        with store.conn:
            store.conn.executemany(
                "INSERT INTO code_search_fts (file_path, symbol, text, kind, fqname, line) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                fts_rows,
            )

        res_file = search_code(store.conn, "common", kind="file", include_tests=False, limit=5)
        assert res_file["count"] == 1
        assert res_file["results"][0]["file_path"] == "app/common_router.py"

        res_no_tests = search_code(store.conn, "common", include_tests=False, limit=5)
        assert res_no_tests["count"] == 1
        assert res_no_tests["results"][0]["file_path"] == "app/common_router.py"


def test_search_masks_secrets_in_cli_and_mcp_snippets(tmp_path: Path, capsys) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_tok = "ghp_" + "1234567890abcdefghij123456"
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "secrets_note.py").write_text(
        f"# Rotate legacy credential {aws_key} and token {gh_tok} soon\n"
        "def rotate_credentials() -> None:\n"
        "    return None\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    docs_dir = str(tmp_path / "docs")
    assert run_index(repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True) in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )

    capsys.readouterr()
    rc = main(
        [
            "query",
            str(repo),
            "search",
            "Rotate legacy credential",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == EXIT_OK
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["count"] >= 1
    cli_snip = cli_payload["results"][0]["snippet"]
    assert aws_key not in cli_snip
    assert gh_tok not in cli_snip
    assert "[REDACTED]" in cli_snip

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, docs_dir=str(docs_dir))
    try:
        mcp_res = handlers.dispatch("search_code", {"query": "Rotate legacy credential"})
        assert mcp_res["found"] is True
        mcp_snip = mcp_res["results"][0]["snippet"]
        assert aws_key not in mcp_snip
        assert gh_tok not in mcp_snip
        assert "[REDACTED]" in mcp_snip
    finally:
        handlers.close()


def test_search_masks_multiline_env_secret_and_clip_boundary_secret(
    tmp_path: Path, capsys
) -> None:
    db_pass = "hunter2secret"
    boundary_tok = "ghp_" + "9876543210abcdefghij987654"
    pad = "word " * 46  # 230 chars so the token straddles DOCSTRING_LIMIT (240)
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "multiline_secrets.py").write_text(
        "# local dev creds\n"
        f"# DB_PASSWORD={db_pass}\n"
        "def load_dev_creds() -> None:\n"
        "    return None\n"
        "\n"
        f"# boundary_marker {pad}\n"
        f"# {boundary_tok}\n"
        "def boundary_helper() -> None:\n"
        "    return None\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    docs_dir = str(tmp_path / "docs")
    assert run_index(repo, cache_dir=cache_dir, docs_dir=docs_dir, tier2_only=True) in (
        EXIT_OK,
        EXIT_DELTA_DETECTED,
    )

    with IndexStore(RepoCachePaths.from_repo(repo, cache_dir).index_db, read_only=True) as store:
        rows = store.conn.execute(
            "SELECT text FROM code_search_fts WHERE file_path = 'app/multiline_secrets.py' "
            "AND kind = 'comment' ORDER BY CAST(line AS INTEGER)"
        ).fetchall()
    assert len(rows) == 2
    stored_env = str(rows[0]["text"])
    stored_boundary = str(rows[1]["text"])
    assert db_pass not in stored_env
    assert "[REDACTED]" in stored_env
    assert "ghp_" not in stored_boundary
    assert boundary_tok not in stored_boundary

    capsys.readouterr()
    rc = main(
        [
            "query",
            str(repo),
            "search",
            "local dev creds",
            "--json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == EXIT_OK
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["count"] >= 1
    cli_snip = cli_payload["results"][0]["snippet"]
    assert db_pass not in cli_snip
    assert "[REDACTED]" in cli_snip

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, docs_dir=str(docs_dir))
    try:
        mcp_res = handlers.dispatch("search_code", {"query": "local dev creds"})
        assert mcp_res["found"] is True
        mcp_snip = mcp_res["results"][0]["snippet"]
        assert db_pass not in mcp_snip
        assert "[REDACTED]" in mcp_snip
    finally:
        handlers.close()
