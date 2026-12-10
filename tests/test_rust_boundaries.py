# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-R3: Rust Cargo boundary rules (data stores and external sinks)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from arch_indexer.core.graph_rules import BoundaryRuleIndex
from arch_indexer.indexer import run_index


def _index_crate(root: Path, name: str, deps: list[str], files: dict[str, str]) -> dict:
    dep_lines = "\n".join(d if "=" in d else f'{d} = "1.0"' for d in deps)
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\n\n[dependencies]\n{dep_lines}\n',
        encoding="utf-8",
    )
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = root / ".cache"
    assert run_index(root, offline=True, cache_dir=cache_dir) in (0, 2)
    return json.loads((root / "docs" / "graph.json").read_text(encoding="utf-8"))


def _boundary_edges(graph: dict) -> set[tuple[str, str]]:
    return {
        (e["source"], e["target"])
        for e in graph.get("edges", [])
        if str(e.get("target", "")).startswith(("ds:", "ext:"))
    }


@pytest.mark.parametrize(
    ("crate", "pos_tok", "neg_tok", "expected_target"),
    [
        ("sqlx", "sqlx::PgPool::connect", "my_sqlx_helper::run", "ds:postgres"),
        ("sea_orm", "sea_orm::Database::connect", "my_sea_orm_helper::run", "ds:sea_orm"),
        ("reqwest", "reqwest::Client::new", "my_reqwest_helper::get", "ext:http"),
        ("redis", "redis::Client::open", "my_cache_helper::open", "ds:redis"),
        ("aws_sdk_s3", "aws_sdk_s3::Client::new", "my_storage_helper::get", "ds:s3"),
        (
            "aws_sdk_dynamodb",
            "aws_sdk_dynamodb::Client::new",
            "my_nosql_helper::put",
            "ds:dynamodb",
        ),
        ("aws_sdk_sqs", "aws_sdk_sqs::Client::new", "my_queue_helper::send", "ds:sqs"),
        ("mongodb", "mongodb::Client::with_uri_str", "my_doc_helper::find", "ds:mongodb"),
        ("lapin", "lapin::Connection::connect", "my_lapin_helper::publish", "ds:rabbitmq"),
        ("lettre", "lettre::SmtpTransport::relay", "my_lettre_helper::send", "ext:smtp"),
        ("diesel", "diesel::PgConnection::establish", "my_orm_helper::connect", "ds:diesel"),
    ],
)
def test_cargo_boundary_rules_positive_and_negative(
    crate: str, pos_tok: str, neg_tok: str, expected_target: str
) -> None:
    idx = BoundaryRuleIndex()
    pos = idx.classify_token_rule(pos_tok, ecosystem="cargo")
    assert pos is not None, f"{crate}: expected positive match for {pos_tok!r}"
    boundary, _kind, canonical, _label, _rule_id = pos
    prefix = "ds" if boundary == "datastore" else "ext"
    assert f"{prefix}:{canonical}" == expected_target

    neg = idx.classify_token_rule(neg_tok, ecosystem="cargo")
    assert neg is None, f"{crate}: expected no match for {neg_tok!r}, got {neg}"


def test_sqlx_query_macro_and_pgpool_emit_postgres_edge(tmp_path: Path) -> None:
    graph = _index_crate(
        tmp_path,
        "sqlx-app",
        ['sqlx = { version = "0.7", features = ["runtime-tokio", "postgres"] }'],
        {
            "src/lib.rs": (
                "use sqlx::PgPool;\n\n"
                "pub async fn connect_db(url: &str) -> PgPool {\n"
                "    PgPool::connect(url).await.unwrap()\n"
                "}\n\n"
                "pub async fn fetch_user(pool: &PgPool) {\n"
                '    let _ = sqlx::query!("SELECT 1").fetch_one(pool).await;\n'
                "}\n"
            ),
        },
    )
    edges = _boundary_edges(graph)
    assert ("sym:sqlx_app.connect_db", "ds:postgres") in edges
    assert ("sym:sqlx_app.fetch_user", "ds:postgres") in edges


def test_sea_orm_reqwest_redis_lapin_dynamodb_lettre_edges(tmp_path: Path) -> None:
    graph = _index_crate(
        tmp_path,
        "multi-app",
        ["sea-orm", "reqwest", "redis", "lapin", "aws-sdk-dynamodb", "lettre"],
        {
            "src/lib.rs": (
                "pub async fn db_op() {\n"
                '    let _ = sea_orm::Database::connect("postgres://localhost/app").await;\n'
                "}\n"
                "pub async fn http_op(url: &str) {\n"
                "    let _ = reqwest::Client::new().get(url).send().await;\n"
                "}\n"
                "pub fn cache_op() {\n"
                '    let _ = redis::Client::open("redis://127.0.0.1/");\n'
                "}\n"
                "pub async fn mq_op() {\n"
                "    let _ = lapin::Connection::connect(\n"
                '        "amqp://127.0.0.1", Default::default()\n'
                "    ).await;\n"
                "}\n"
                "pub fn ddb_op(cfg: &str) {\n"
                "    let _ = aws_sdk_dynamodb::Client::new(cfg);\n"
                "}\n"
                "pub fn mail_op() {\n"
                '    let _ = lettre::SmtpTransport::relay("smtp.example.com");\n'
                "}\n"
            ),
        },
    )
    edges = _boundary_edges(graph)
    assert ("sym:multi_app.db_op", "ds:sea_orm") in edges
    assert ("sym:multi_app.http_op", "ext:http") in edges
    assert ("sym:multi_app.cache_op", "ds:redis") in edges
    assert ("sym:multi_app.mq_op", "ds:rabbitmq") in edges
    assert ("sym:multi_app.ddb_op", "ds:dynamodb") in edges
    assert ("sym:multi_app.mail_op", "ext:smtp") in edges


def test_negative_unrelated_helpers_do_not_emit_boundaries(tmp_path: Path) -> None:
    graph = _index_crate(
        tmp_path,
        "clean-app",
        [],
        {
            "src/lib.rs": (
                "mod my_sqlx_helper {\n    pub fn run() {}\n}\n"
                "mod my_reqwest_helper {\n    pub fn get() {}\n}\n"
                "pub fn handler() {\n"
                "    let redis = 1;\n"
                "    let _ = redis;\n"
                "    my_sqlx_helper::run();\n"
                "    my_reqwest_helper::get();\n"
                "}\n"
            ),
        },
    )
    assert _boundary_edges(graph) == set()


def test_local_types_named_like_datastores_do_not_emit_boundaries(tmp_path: Path) -> None:
    graph = _index_crate(
        tmp_path,
        "app",
        [],
        {
            "src/lib.rs": (
                "#[derive(Default)]\npub struct MongoRepo;\n"
                "#[derive(Default)]\npub struct PostgresPool;\n"
                "#[derive(Default)]\npub struct KafkaProducer;\n"
                "macro_rules! redis_cmd { () => {} }\n"
                "pub fn d() {\n"
                "    let _ = MongoRepo::default();\n"
                "    let _ = PostgresPool::default();\n"
                "    let _ = KafkaProducer::default();\n"
                "    redis::cmd!();\n"
                "    redis_cmd!();\n"
                "}\n"
            ),
        },
    )
    assert _boundary_edges(graph) == set()


def test_declared_dependency_with_dash_still_emits_boundary(tmp_path: Path) -> None:
    graph = _index_crate(
        tmp_path,
        "s3-app",
        ["aws-sdk-s3"],
        {
            "src/lib.rs": "pub fn put() {\n    let _ = aws_sdk_s3::Client::new();\n}\n",
        },
    )
    assert ("sym:s3_app.put", "ds:s3") in _boundary_edges(graph)


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("sqlx::PgPool::connect", "postgres"),
        ("sqlx::postgres::PgPoolOptions::new", "postgres"),
        ("sqlx::PgConnection::connect", "postgres"),
        ("sqlx::MySqlPool::connect", "mysql"),
        ("sqlx::mysql::MySqlPoolOptions::new", "mysql"),
        ("sqlx::SqlitePool::connect", "sqlite"),
        ("sqlx::sqlite::SqliteConnectOptions::new", "sqlite"),
        ("sqlx::query!", "sql"),
        ("sqlx::Pool::connect", "sql"),
    ],
)
def test_sqlx_rules_label_each_backend(token: str, expected: str) -> None:
    hit = BoundaryRuleIndex().classify_token_rule(token, ecosystem="cargo")
    assert hit is not None
    assert (hit[0], hit[2]) == ("datastore", expected)


def _sqlx_targets(tmp_path: Path, dep: str, body: str) -> set[str]:
    graph = _index_crate(tmp_path, "db-app", [dep], {"src/lib.rs": body})
    return {t for s, t in _boundary_edges(graph) if s.startswith("sym:db_app.")}


_QUERY_ONLY = 'pub async fn q() {\n    let _ = sqlx::query!("SELECT 1");\n}\n'


def test_sqlx_query_without_backend_feature_is_neutral_sql(tmp_path: Path) -> None:
    assert _sqlx_targets(tmp_path, "sqlx", _QUERY_ONLY) == {"ds:sql"}


def test_sqlx_mysql_and_sqlite_pools_are_not_labelled_postgres(tmp_path: Path) -> None:
    body = (
        "pub async fn m(url: &str) {\n    let _ = sqlx::MySqlPool::connect(url).await;\n}\n"
        "pub async fn s(url: &str) {\n    let _ = sqlx::SqlitePool::connect(url).await;\n}\n"
    )
    assert _sqlx_targets(tmp_path, "sqlx", body) == {"ds:mysql", "ds:sqlite"}


@pytest.mark.parametrize(
    ("features", "expected"),
    [
        ('["runtime-tokio", "sqlite"]', "ds:sqlite"),
        ('["mysql"]', "ds:mysql"),
        ('["postgres"]', "ds:postgres"),
        ('["postgres", "mysql"]', "ds:sql"),
        ('["runtime-tokio"]', "ds:sql"),
    ],
)
def test_sqlx_query_uses_single_enabled_backend_feature(
    tmp_path: Path, features: str, expected: str
) -> None:
    dep = f'sqlx = {{ version = "0.7", features = {features} }}'
    assert _sqlx_targets(tmp_path, dep, _QUERY_ONLY) == {expected}


def test_sqlx_explicit_backend_type_wins_over_feature(tmp_path: Path) -> None:
    dep = 'sqlx = { version = "0.7", features = ["postgres", "sqlite"] }'
    body = "pub async fn s(url: &str) {\n    let _ = sqlx::SqlitePool::connect(url).await;\n}\n"
    assert _sqlx_targets(tmp_path, dep, body) == {"ds:sqlite"}


@pytest.mark.parametrize(
    ("member_dep", "expected"),
    [
        ("sqlx = { workspace = true }", "ds:postgres"),
        ('sqlx = "0.7"', "ds:sql"),
    ],
)
def test_sqlx_workspace_inherited_backend_feature(
    tmp_path: Path, member_dep: str, expected: str
) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["app"]\n\n[workspace.dependencies]\n'
        'sqlx = { version = "0.7", features = ["runtime-tokio", "postgres"] }\n',
        encoding="utf-8",
    )
    app = tmp_path / "app"
    (app / "src").mkdir(parents=True)
    (app / "Cargo.toml").write_text(
        f'[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\n{member_dep}\n',
        encoding="utf-8",
    )
    (app / "src" / "lib.rs").write_text(_QUERY_ONLY, encoding="utf-8")
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    assert {t for _s, t in _boundary_edges(graph)} == {expected}


def test_sqlx_macro_raw_symbol_keeps_source_call_path(tmp_path: Path) -> None:
    dep = 'sqlx = { version = "0.7", features = ["postgres"] }'
    graph = _index_crate(tmp_path, "db-app", [dep], {"src/lib.rs": _QUERY_ONLY})
    assert ("sym:db_app.q", "ds:postgres") in _boundary_edges(graph)
    db_path = next((tmp_path / ".cache" / "repos").glob("*/index.db"))
    with sqlite3.connect(db_path) as conn:
        raw = {r[0] for r in conn.execute("SELECT raw_symbol FROM unresolved_refs")}
    assert "sqlx.query" in raw
    assert not any(sym.startswith("sqlx.postgres") for sym in raw)
