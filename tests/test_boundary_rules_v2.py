from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer import scip_pb2
from arch_indexer.graph import build_graph
from arch_indexer.graph_rules import classify_token, classify_token_rule, edge_kind_for_token
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.scip import ingest_scip
from arch_indexer.store import IndexStore

GITHUB = ("sink", "http_api", "github", "GitHub API")


def test_caffeine_is_not_github() -> None:
    assert classify_token("com.github.benmanes.caffeine.cache.Caffeine") is None
    assert classify_token("com.github.benmanes.caffeine.cache.Caffeine#newBuilder") is None


@pytest.mark.parametrize("token", ["org.kohsuke.github.GitHub", "github.Github"])
def test_github_sinks(token: str) -> None:
    assert classify_token(token) == GITHUB


def test_go_host_is_not_github() -> None:
    assert classify_token("github.com/gin-gonic/gin") is None


def test_node_sqlite_and_vector_stores() -> None:
    assert classify_token("node:sqlite") == ("datastore", "sql", "sqlite", "SQLite")
    assert classify_token("langchain_community.vectorstores.FAISS") == (
        "datastore",
        "vector_store",
        "faiss",
        "FAISS index",
    )
    rule = classify_token_rule("langchain_community.vectorstores.FAISS")
    assert rule is not None
    assert rule[4] == "builtin:langchain_community.vectorstores.faiss"


def test_llm_and_http_sinks() -> None:
    assert classify_token("langchain_ollama.OllamaEmbeddings") == (
        "sink",
        "llm_api",
        "ollama",
        "Ollama",
    )
    assert classify_token("langchain_community.chat_models.ChatOllama") == (
        "sink",
        "llm_api",
        "ollama",
        "Ollama",
    )
    assert classify_token("openai.OpenAI")[:3] == ("sink", "llm_api", "openai")
    for token in ("java.net.http.HttpClient", "org.springframework.web.client.RestClient"):
        assert classify_token(token) == ("sink", "http_api", "http", "HTTP API")


def test_anchoring_rejects_mid_path_and_partial_segments() -> None:
    assert classify_token("com.acme.requests.Foo") is None
    assert classify_token("google.genaiclient.Thing") is None
    assert classify_token("google.genai.Client") is not None


def test_existing_cases_still_hold() -> None:
    assert classify_token("@prisma/client") == (
        "datastore",
        "sql",
        "prisma",
        "SQL database (Prisma)",
    )
    assert classify_token("@sendgrid/mail") == ("sink", "smtp", "sendgrid", "SendGrid")
    assert classify_token("stripe/lib") == ("sink", "http_api", "stripe", "Stripe API")


def test_edge_kinds() -> None:
    assert edge_kind_for_token("x.llm", boundary_kind="llm_api") == "http_request"
    base = "langchain_community.vectorstores.FAISS"
    assert edge_kind_for_token(f"{base}.similarity_search", boundary_kind="vector_store") == "reads"
    assert edge_kind_for_token(f"{base}.save_local", boundary_kind="vector_store") == "writes"
    assert edge_kind_for_token(f"{base}.from_documents", boundary_kind="vector_store") == "writes"
    # Package prefix containing "persist" must not trigger writes on read methods.
    pkg = "com.acme.autometadata.persistence.jpa.SpringDataEmbeddingRepository"
    assert (
        edge_kind_for_token(f"{pkg}.findNearestNeighbors", boundary_kind="vector_store") == "reads"
    )
    assert edge_kind_for_token(f"{pkg}.countEmbeddings", boundary_kind="vector_store") == "reads"
    assert edge_kind_for_token(f"{pkg}.saveEmbedding", boundary_kind="vector_store") == "writes"
    assert edge_kind_for_token(f"{pkg}.upsertEmbedding", boundary_kind="vector_store") == "writes"
    assert (
        edge_kind_for_token(
            "org.springframework.data.repository.CrudRepository.save",
            boundary_kind="vector_store",
        )
        == "writes"
    )
    assert (
        edge_kind_for_token(
            "org.springframework.data.repository.CrudRepository.findById",
            boundary_kind="vector_store",
        )
        == "reads"
    )
    assert (
        edge_kind_for_token(
            "software.amazon.awssdk.services.s3.model.PutObjectRequest.builder",
            boundary_kind="filesystem",
        )
        == "writes"
    )
    assert (
        edge_kind_for_token(
            "software.amazon.awssdk.services.s3.model.DeleteObjectRequest.builder",
            boundary_kind="filesystem",
        )
        == "writes"
    )


def test_typescript_lib_global_fetch_is_http_sink() -> None:
    assert classify_token("lib.lib.dom.d.ts.fetch") == ("sink", "http_api", "http", "HTTP API")


def test_tier1_typescript_package_imports_are_data_store_evidence(tmp_path: Path) -> None:
    """A package import SCIP omits as an occurrence still names the real store.

    scip-typescript emits no occurrence for a package import that does not resolve
    into ``node_modules``; the import statement is the contract that the file
    depends on ``better-sqlite3`` and ``node:sqlite``.
    """
    repo = tmp_path / "repo"
    (repo / "web" / "api").mkdir(parents=True)
    db = repo / "web" / "api" / "db.ts"
    db.write_text(
        'import Database from "better-sqlite3";\n'
        "\n"
        'const db = new Database("fqd.db");\n'
        "\n"
        "export function listRows(): unknown[] {\n"
        '  return db.prepare("select 1").all();\n'
        "}\n"
    )
    db2 = repo / "web" / "api" / "db2.ts"
    db2.write_text(
        'import { DatabaseSync } from "node:sqlite";\n'
        "\n"
        'const native = new DatabaseSync("fqd-native.db");\n'
        "\n"
        "export function listNative(): unknown[] {\n"
        '  return native.prepare("select 1").all();\n'
        "}\n"
    )

    db_module = "scip-typescript npm fqd-like 0.1.0 web/api/`db.ts`/"
    db2_module = "scip-typescript npm fqd-like 0.1.0 web/api/`db2.ts`/"
    scip_index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="web/api/db.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=db_module,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{db_module}listRows().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[4, 16, 24],
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="web/api/db2.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=db2_module,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{db2_module}listNative().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[4, 16, 26],
                    ),
                ],
            ),
        ]
    )
    scip_path = tmp_path / "typescript_sqlite.scip"
    scip_path.write_bytes(scip_index.SerializeToString())
    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=repo,
        files=[db, db2],
    )

    result = ingest_scip(scip_path, unit)

    assert {
        (ref["file_path"], ref["line"], ref["raw_symbol"]) for ref in result.unresolved_refs
    } == {
        ("web/api/db.ts", 1, "better-sqlite3"),
        ("web/api/db2.ts", 1, "node:sqlite"),
    }

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=result.files,
            symbols=result.symbols,
            references=result.references,
            unresolved_refs=result.unresolved_refs,
        )
        graph = build_graph(store, repo)

    assert [
        (data_store["id"], data_store["kind"], data_store["evidence"])
        for data_store in graph["data_stores"]
    ] == [("ds:sqlite", "sql", ["web/api/db.ts:1", "web/api/db2.ts:1"])]


def test_tier1_typescript_in_repo_bare_import_is_not_external(tmp_path: Path) -> None:
    """A bare specifier resolved to a repo symbol is not an external boundary.

    With tsconfig ``baseUrl: "src"`` scip-typescript resolves ``github/client`` to
    ``src/github/client.ts`` and records an occurrence for the imported symbol, so
    the import statement names repo code rather than the GitHub API.
    """
    repo = tmp_path / "repo"
    (repo / "src" / "github").mkdir(parents=True)
    (repo / "src" / "app").mkdir(parents=True)
    client = repo / "src" / "github" / "client.ts"
    client.write_text("export function listRepos(): string[] {\n  return [];\n}\n")
    main = repo / "src" / "app" / "main.ts"
    main.write_text(
        'import { listRepos } from "github/client";\n'
        "\n"
        "export function run(): string[] {\n"
        "  return listRepos();\n"
        "}\n"
    )

    client_module = "scip-typescript npm fqd-like 0.1.0 src/github/`client.ts`/"
    list_repos = f"{client_module}listRepos()."
    main_module = "scip-typescript npm fqd-like 0.1.0 src/app/`main.ts`/"
    scip_index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="src/github/client.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=client_module,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=list_repos,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 16, 25],
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="src/app/main.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=main_module,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=list_repos,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        range=[0, 9, 18],
                    ),
                    scip_pb2.Occurrence(
                        symbol=list_repos,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        range=[3, 9, 18],
                    ),
                ],
            ),
        ]
    )
    scip_path = tmp_path / "typescript_in_repo_import.scip"
    scip_path.write_bytes(scip_index.SerializeToString())
    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=repo,
        files=[client, main],
    )

    result = ingest_scip(scip_path, unit)

    assert result.unresolved_refs == []
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=result.files,
            symbols=result.symbols,
            references=result.references,
            unresolved_refs=result.unresolved_refs,
        )
        graph = build_graph(store, repo)

    assert graph["external_sinks"] == []


def test_boundary_rule_index_memoizes_http_wrappers_repo_stores_and_dependencies(
    tmp_path: Path, monkeypatch
) -> None:
    """Memoize classify_token_rule across graph builders and build_dependencies."""
    from arch_indexer.dependencies import build_dependencies
    from arch_indexer.graph_rules import BoundaryRuleIndex
    from arch_indexer.rule_engine import (
        BoundaryRule,
        load_builtin_boundary_rules,
        merge_boundary_rules,
    )

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    app_py = repo / "src" / "app.py"
    app_py.write_text("def fn(url):\n    return client.get(url)\n", encoding="utf-8")

    with IndexStore(tmp_path / "index.db") as store:
        facts = [
            {
                "kind": "call",
                "file_path": "src/app.py",
                "line": 2,
                "col": 11,
                "name_text": "client.get",
                "name_fqname": "some_lib.HttpClient.get",
                "args_json": '[{"text": "url"}]',
                "extra_json": '{"enclosing_params": ["url"]}',
            }
            for _ in range(400)
        ]
        rels = [
            {
                "source_fqname": "src.app.fn",
                "target_fqname": "external.BaseRepo",
                "kind": "extends",
                "file_path": "src/app.py",
                "line": 1,
                "tier": "tree-sitter",
            }
            for _ in range(100)
        ]
        store.insert_unit_data(
            unit_id="python:.",
            files=[
                {
                    "path": "src/app.py",
                    "language": "python",
                    "sha256": "abc",
                    "line_count": 2,
                    "module": "src.app",
                    "tier": "tree-sitter",
                }
            ],
            symbols=[
                {
                    "fqname": "src.app.fn",
                    "name": "fn",
                    "kind": "function",
                    "file_path": "src/app.py",
                    "start_line": 1,
                    "end_line": 2,
                    "body_sha256": "def",
                }
            ],
            symbol_relations=rels,
            facts=facts,
            unresolved_refs=[
                {
                    "file_path": "src/app.py",
                    "line": 2,
                    "raw_symbol": "requests.get",
                    "language": "python",
                    "ref_kind": "call",
                }
                for _ in range(100)
            ],
        )

        uncached_calls = 0
        orig_uncached = BoundaryRuleIndex._classify_uncached

        def counted_uncached(self, token, ecosystem):
            nonlocal uncached_calls
            uncached_calls += 1
            return orig_uncached(self, token, ecosystem)

        monkeypatch.setattr(BoundaryRuleIndex, "_classify_uncached", counted_uncached)
        build_graph(store, repo)
        # Only unique (token, ecosystem) pairs should miss the memo across all 600 calls.
        assert uncached_calls <= 4

        uncached_calls = 0
        import_facts = [
            {
                "kind": "import",
                "file_path": "src/app.py",
                "line": 1,
                "name_text": "requests",
                "name_fqname": "requests",
            }
            for _ in range(300)
        ]
        rules = merge_boundary_rules(
            load_builtin_boundary_rules(),
            [
                BoundaryRule(
                    id="repo:custom",
                    kind="external",
                    boundary_kind="http_api",
                    canonical="custom",
                    label="Custom",
                    match_type="package",
                    pattern="custom_pkg",
                    source="repo",
                )
            ],
        )
        build_dependencies(import_facts, [], [], boundary_rules=rules)
        assert uncached_calls == 1


def test_com_github_maven_prefixes_emit_no_github_boundary(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/Cache.java",
                    "language": "java",
                    "sha256": "a" * 64,
                    "line_count": 20,
                    "module": "mod.cache",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "com.acme.Cache.build",
                    "name": "build",
                    "kind": "method",
                    "file_path": "src/Cache.java",
                    "start_line": 5,
                    "end_line": 18,
                    "body_sha256": "b" * 64,
                }
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/Cache.java",
                    "line": 2,
                    "raw_symbol": "com.github.benmanes.caffeine.cache.Caffeine",
                    "language": "java",
                    "ref_kind": "import",
                },
                {
                    "file_path": "src/Cache.java",
                    "line": 3,
                    "raw_symbol": "com.github",
                    "language": "java",
                    "ref_kind": "import",
                },
                {
                    "file_path": "src/Cache.java",
                    "line": 10,
                    "raw_symbol": "com.github.benmanes.caffeine.cache.Caffeine.newBuilder",
                    "language": "java",
                    "ref_kind": "call",
                },
            ]
        )
        graph = build_graph(store, repo)
    assert all(s["id"] != "ext:github" for s in graph["external_sinks"])
    assert all(s["id"] != "ext:github" for s in graph["unlinked_external_sinks"])
    assert all(e["target"] != "ext:github" for e in graph["edges"])


def test_http_exception_type_refs_emit_no_http_request_edges(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/Engine.java",
                    "language": "java",
                    "sha256": "b" * 64,
                    "line_count": 30,
                    "module": "mod.engine",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "com.acme.Engine.stream",
                    "name": "stream",
                    "kind": "method",
                    "file_path": "src/Engine.java",
                    "start_line": 5,
                    "end_line": 25,
                    "body_sha256": "b" * 64,
                }
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/Engine.java",
                    "line": 12,
                    "raw_symbol": "java.net.http.HttpTimeoutException",
                    "language": "java",
                    "ref_kind": None,
                },
                {
                    "file_path": "src/Engine.java",
                    "line": 14,
                    "raw_symbol": "java.net.http.HttpConnectTimeoutException",
                    "language": "java",
                    "ref_kind": "call",
                },
            ]
        )
        graph = build_graph(store, repo)
    assert [e for e in graph["edges"] if e["kind"] == "http_request"] == []
    assert graph["external_sinks"] == []
    assert [rec["id"] for rec in graph["unlinked_external_sinks"]] == ["ext:http"]
    assert graph["unlinked_external_sinks"][0]["evidence"] == [
        "src/Engine.java:12",
        "src/Engine.java:14",
    ]


def test_zero_edge_external_sink_suppressed_while_sql_schema_kept(tmp_path: Path) -> None:
    import json

    repo = tmp_path / "repo"
    repo.mkdir()
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/client.py",
                    "language": "python",
                    "sha256": "c" * 64,
                    "line_count": 10,
                    "module": "mod.client",
                    "tier": "tree-sitter",
                    "ecosystem": "pypi",
                }
            ]
        )
        # Import-only sink reference: adds evidence to boundaries, emits 0 edges.
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/client.py",
                    "line": 1,
                    "raw_symbol": "stripe",
                    "language": "python",
                    "ref_kind": "import",
                }
            ]
        )
        store.insert_infra_artifacts(
            [
                {
                    "file_path": "db/001_init.sql",
                    "line": 1,
                    "kind": "sql_migration",
                    "summary_json": json.dumps({"type": "table", "table": "users"}),
                }
            ]
        )
        graph = build_graph(store, repo)
    assert graph["external_sinks"] == []
    assert [rec["id"] for rec in graph["unlinked_external_sinks"]] == ["ext:stripe"]
    assert graph["unlinked_external_sinks"][0]["evidence"] == ["src/client.py:1"]
    assert [ds["id"] for ds in graph["data_stores"]] == ["ds:sql-schema"]


def test_boundary_edges_deduplicated_with_site_count_and_sorted_sites(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/dao.py",
                    "language": "python",
                    "sha256": "d" * 64,
                    "line_count": 60,
                    "module": "mod.dao",
                    "tier": "tree-sitter",
                    "ecosystem": "pypi",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "src.dao.load_all",
                    "name": "load_all",
                    "kind": "function",
                    "file_path": "src/dao.py",
                    "start_line": 1,
                    "end_line": 55,
                    "body_sha256": "b" * 64,
                }
            ]
        )
        # 7 calls to sqlite3.connect -> 1 edge with site_count=7, sites capped at 5.
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/dao.py",
                    "line": ln,
                    "raw_symbol": "sqlite3.connect",
                    "language": "python",
                    "ref_kind": "call",
                }
                for ln in (40, 12, 30, 5, 25, 18, 50)
            ]
        )
        graph = build_graph(store, repo)
    assert graph["schema_version"] == "1.4"
    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlite"]
    assert len(ds_edges) == 1
    edge = ds_edges[0]
    assert edge["file"] == "src/dao.py"
    assert edge["line"] == 5
    assert edge["metadata"]["site_count"] == 7
    assert edge["metadata"]["sites"] == [
        "src/dao.py:5",
        "src/dao.py:12",
        "src/dao.py:18",
        "src/dao.py:25",
        "src/dao.py:30",
    ]


def test_frontend_fetch_relative_and_template_suppresses_ext_http_and_evidence(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "ui").mkdir(parents=True)
    ts_src = (
        "export async function loadSession(baseUrl: string, path: string) {\n"
        "  await fetch(`${baseUrl}${path}`);\n"
        "  await fetch('/api/x');\n"
        "  return fetch('https://api.example.com/x');\n"
        "}\n"
    )
    (repo / "ui" / "http.ts").write_text(ts_src, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "ui/http.ts",
                    "language": "typescript",
                    "sha256": "d" * 64,
                    "line_count": len(ts_src.splitlines()),
                    "module": "mod.ui",
                    "tier": "scip",
                    "ecosystem": "npm",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "ui/http.ts.loadSession",
                    "name": "loadSession",
                    "kind": "function",
                    "file_path": "ui/http.ts",
                    "start_line": 1,
                    "end_line": 5,
                    "body_sha256": "e" * 64,
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "${baseUrl}${path}",
                    "file_path": "ui/http.ts",
                    "line": 2,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "/api/x",
                    "file_path": "ui/http.ts",
                    "line": 3,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "https://api.example.com/x",
                    "file_path": "ui/http.ts",
                    "line": 4,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "ui/http.ts",
                    "line": ln,
                    "raw_symbol": "lib.lib.dom.d.ts.fetch",
                    "language": "typescript",
                    "ref_kind": "call",
                }
                for ln in (2, 3, 4)
            ]
        )
        graph = build_graph(store, repo)

    http_edges = [e for e in graph["edges"] if e["kind"] == "http_request"]
    assert [(e["source"], e["target"], e["line"]) for e in http_edges] == [
        ("sym:ui/http.ts.loadSession", "ext:host:api.example.com", 4)
    ]
    assert [s["id"] for s in graph["external_sinks"]] == ["ext:host:api.example.com"]
    assert graph["unlinked_external_sinks"] == []


def test_frontend_fetch_identifier_keeps_ext_http_while_relative_route_suppressed(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "ui").mkdir(parents=True)
    ts_src = (
        "const GITHUB = 'https://api.github.com';\n"
        "export function loadExternal() {\n"
        "  return fetch(GITHUB);\n"
        "}\n"
        "export function loadRelative() {\n"
        "  return fetch('/api/x');\n"
        "}\n"
    )
    (repo / "ui" / "http.ts").write_text(ts_src, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "ui/http.ts",
                    "language": "typescript",
                    "sha256": "f" * 64,
                    "line_count": len(ts_src.splitlines()),
                    "module": "mod.ui",
                    "tier": "scip",
                    "ecosystem": "npm",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "ui/http.ts.loadExternal",
                    "name": "loadExternal",
                    "kind": "function",
                    "file_path": "ui/http.ts",
                    "start_line": 2,
                    "end_line": 4,
                    "body_sha256": "a" * 64,
                },
                {
                    "fqname": "ui/http.ts.loadRelative",
                    "name": "loadRelative",
                    "kind": "function",
                    "file_path": "ui/http.ts",
                    "start_line": 5,
                    "end_line": 7,
                    "body_sha256": "b" * 64,
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "fetch",
                    "file_path": "ui/http.ts",
                    "line": 3,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "/api/x",
                    "file_path": "ui/http.ts",
                    "line": 6,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "ui/http.ts",
                    "line": ln,
                    "raw_symbol": "lib.lib.dom.d.ts.fetch",
                    "language": "typescript",
                    "ref_kind": "call",
                }
                for ln in (3, 6)
            ]
        )
        graph = build_graph(store, repo)

    http_edges = [e for e in graph["edges"] if e["kind"] == "http_request"]
    assert [(e["source"], e["target"], e["line"]) for e in http_edges] == [
        ("sym:ui/http.ts.loadExternal", "ext:http", 3)
    ]
