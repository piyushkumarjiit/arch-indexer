# SPDX-License-Identifier: FSL-1.1-ALv2
"""End-to-end and rule-level tests for ``call_arg`` boundary rules and measured sinks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from arch_indexer.cli import main
from arch_indexer.graph import load_graph
from arch_indexer.graph_rules import classify_token_rule


def _index(tmp_path: Path, files: dict[str, str], name: str = "repo") -> dict[str, Any]:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    cache = tmp_path / f"{name}-cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    return load_graph(repo / "docs" / "graph.json")


def _boundary_edges(graph: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [
        (str(e["source"]), str(e["target"]), str(e["kind"]))
        for e in graph["edges"]
        if str(e["target"]).startswith(("ds:", "ext:"))
    ]


def _targets(graph: dict[str, Any]) -> set[str]:
    return {t for _, t, _ in _boundary_edges(graph)}


def test_boto3_literal_and_kwarg_dispatch(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                "\n"
                "def save_item():\n"
                '    ddb = boto3.client("dynamodb")\n'
                '    ddb.put_item(TableName="users", Item={})\n'
                "\n"
                "def enqueue():\n"
                '    sqs = boto3.client(service_name="sqs")\n'
                '    sqs.send_message(QueueUrl="q", MessageBody="hi")\n'
                "\n"
                "def scan_table():\n"
                '    tbl = boto3.resource("dynamodb")\n'
                '    tbl.get_item(Key={"id": "1"})\n'
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:dynamodb" in targets
    assert "ds:sqs" in targets
    assert "ds:s3" not in targets
    assert "ds:aws" not in targets
    assert any("save_item" in s and t == "ds:dynamodb" and k == "writes" for s, t, k in edges)
    assert any("enqueue" in s and t == "ds:sqs" and k == "publishes" for s, t, k in edges)
    assert any("scan_table" in s and t == "ds:dynamodb" and k == "reads" for s, t, k in edges)


def test_boto3_literal_const_ref_arg(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                'SVC = "sns"\n'
                "\n"
                "def notify():\n"
                "    c = boto3.client(SVC)\n"
                '    c.publish(TopicArn="arn:aws:sns:us-east-1:1:t", Message="ok")\n'
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:sns" in targets
    assert "ds:s3" not in targets
    assert "ds:aws" not in targets
    assert any("notify" in s and t == "ds:sns" and k == "publishes" for s, t, k in edges)


def test_boto3_unknown_var_fallback_to_aws(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                "\n"
                "def make_call(svc_param):\n"
                "    c = boto3.client(svc_param)\n"
                "    return c.list_objects()\n"
            )
        },
    )
    targets = _targets(graph)

    assert "ds:aws" in targets
    assert "ds:s3" not in targets


def test_boto3_s3_preserved(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "uploaders.py": (
                "import boto3\n"
                "\n"
                "def upload(buf):\n"
                '    s3 = boto3.client("s3")\n'
                '    s3.upload_fileobj(buf, "bucket", "key")\n'
            )
        },
    )
    targets = _targets(graph)

    assert "ds:s3" in targets
    assert "ds:aws" not in targets


def test_aioboto3_async_with_local_session(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import aioboto3\n"
                "\n"
                "async def load_item():\n"
                "    session = aioboto3.Session()\n"
                '    async with session.client("dynamodb") as ddb:\n'
                '        return await ddb.get_item(TableName="users", Key={"id": "1"})\n'
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:dynamodb" in targets
    assert "ds:s3" not in targets
    assert "ds:aws" not in targets
    assert any("load_item" in s and t == "ds:dynamodb" and k == "reads" for s, t, k in edges)


def test_call_arg_repo_override_precedence(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            ".arch-indexer.toml": (
                "[[rule]]\n"
                'id = "builtin:boto3.dynamodb"\n'
                'kind = "data_store"\n'
                'boundary_kind = "nosql"\n'
                'canonical = "custom-dynamo"\n'
                'label = "Custom DynamoDB"\n'
                'ecosystems = ["pypi"]\n'
                'match = { call_arg = { call = ["boto3.client"], arg0 = "dynamodb" } }\n'
            ),
            "app.py": (
                "import boto3\n"
                "\n"
                "def save_item():\n"
                '    ddb = boto3.client("dynamodb")\n'
                '    ddb.put_item(TableName="users", Item={})\n'
            ),
        },
    )
    targets = _targets(graph)

    assert "ds:custom-dynamo" in targets
    assert "ds:dynamodb" not in targets
    assert "ds:aws" not in targets


def test_new_measured_store_and_sink_rules_pos_and_neg() -> None:
    positives = [
        ("@clickhouse/client.createClient", "npm", "clickhouse"),
        ("clickhouse_connect.get_client", "pypi", "clickhouse"),
        ("sentry_sdk.init", "pypi", "sentry"),
        ("emails.message.Message", "pypi", "smtp"),
        ("literalai.AsyncLiteralClient", "pypi", "literalai"),
    ]
    for token, eco, expected in positives:
        hit = classify_token_rule(token, ecosystem=eco)
        assert hit is not None, f"Expected match for {token!r} ({eco})"
        assert hit[2] == expected, f"Expected {expected!r} for {token!r}, got {hit[2]!r}"

    negatives = [
        ("acme.emails.send", "pypi"),
        ("app.emails.utils.format_body", "pypi"),
        ("acme.clickhouse_helper.run", "pypi"),
        ("acme.sentry_wrapper.noop", "pypi"),
        ("acme.literalai_mock.call", "pypi"),
    ]
    for token, eco in negatives:
        hit = classify_token_rule(token, ecosystem=eco)
        assert hit is None, f"Unexpected match for {token!r} ({eco}): {hit}"


def test_boto3_resource_derived_handles_keep_service(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                "\n"
                "def save_user():\n"
                '    ddb = boto3.resource("dynamodb")\n'
                '    table = ddb.Table("users")\n'
                "    table.put_item(Item={})\n"
                "\n"
                "def save_order():\n"
                '    ddb = boto3.resource("dynamodb")\n'
                '    if (orders := ddb.Table("orders")):\n'
                "        orders.put_item(Item={})\n"
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:aws" not in targets
    assert any("save_user" in s and t == "ds:dynamodb" and k == "writes" for s, t, k in edges)
    assert any("save_order" in s and t == "ds:dynamodb" and k == "writes" for s, t, k in edges)


def test_boto3_session_client_dispatch(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                "\n"
                "def upload(buf):\n"
                "    session = boto3.Session()\n"
                '    s3 = session.client("s3")\n'
                '    s3.upload_fileobj(buf, "bucket", "key")\n'
                "\n"
                "def enqueue():\n"
                "    session = boto3.session.Session()\n"
                '    sqs = session.client("sqs")\n'
                '    sqs.send_message(QueueUrl="q", MessageBody="hi")\n'
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:aws" not in targets
    assert any("upload" in s and t == "ds:s3" for s, t, _ in edges)
    assert any("enqueue" in s and t == "ds:sqs" and k == "publishes" for s, t, k in edges)


def test_boto3_chained_session_client_dispatch(tmp_path: Path) -> None:
    # A literal service on an inline ``Session()`` must resolve like the
    # two-line ``session = boto3.Session(); session.client(...)`` form.
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                "\n"
                "def upload(buf):\n"
                '    s3 = boto3.Session().client("s3")\n'
                '    s3.upload_fileobj(buf, "bucket", "key")\n'
                "\n"
                "def enqueue():\n"
                '    sqs = boto3.session.Session().client("sqs")\n'
                '    sqs.send_message(QueueUrl="q", MessageBody="hi")\n'
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:aws" not in targets
    assert any("upload" in s and t == "ds:s3" for s, t, _ in edges)
    assert any("enqueue" in s and t == "ds:sqs" and k == "publishes" for s, t, k in edges)


def test_call_arg_override_does_not_relabel_same_line_boundaries(tmp_path: Path) -> None:
    graph = _index(
        tmp_path,
        {
            "app.py": (
                "import boto3\n"
                "import requests\n"
                "\n"
                "def share(url):\n"
                '    requests.post(url, data=boto3.client("s3").generate_presigned_url("x"))\n'
            )
        },
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}

    assert "ds:s3" in targets
    assert any(t.startswith("ext:") for t in targets), targets
    assert "ds:aws" not in targets


def test_pr_w2_3_npm_pypi_and_sql_dialect_rules(tmp_path: Path) -> None:
    """PR-W2-3: missing npm/PyPI rules and JS/TS SQL dialect call_arg rules."""
    # 1. Token classification for all new npm and PyPI packages (positive + negative)
    npm_cases = [
        ("mariadb.createConnection", "mariadb"),
        ("pg.Pool", "postgres"),
        ("mssql.connect", "sqlserver"),
        ("oracledb.getConnection", "oracle"),
        ("tedious.Connection", "sqlserver"),
        ("redbean-node.R", "redbean"),
        ("ioredis.Redis", "redis"),
        ("mqtt.connect", "mqtt"),
        ("web-push.sendNotification", "webpush"),
    ]
    for token, expected_canon in npm_cases:
        hit = classify_token_rule(token, ecosystem="npm")
        assert hit is not None and hit[2] == expected_canon, f"{token} -> {hit}"

    pypi_cases = [
        ("obstore.put", "s3"),
        ("advanced_alchemy.extensions.litestar.SQLAlchemyPlugin", "sqlalchemy"),
        ("litestar_email.EmailMessage", "smtp"),
        ("aiosmtplib.send", "smtp"),
    ]
    for token, expected_canon in pypi_cases:
        hit = classify_token_rule(token, ecosystem="pypi")
        assert hit is not None and hit[2] == expected_canon, f"{token} -> {hit}"

    # 2. End-to-end JS/TS SQL dialect call_arg dispatch
    graph = _index(
        tmp_path,
        {
            "db.js": (
                "const knex = require('knex');\n"
                "const { Sequelize } = require('sequelize');\n"
                "const { DataSource } = require('typeorm');\n"
                "\n"
                "function initSqlite() {\n"
                "  return knex({ client: 'sqlite3', connection: { filename: './db.sqlite' } });\n"
                "}\n"
                "function initPg() {\n"
                "  return knex({ client: 'pg', connection: process.env.DATABASE_URL });\n"
                "}\n"
                "function initSequelize() {\n"
                "  return new Sequelize('app', 'u', 'p', { dialect: 'mariadb' });\n"
                "}\n"
                "function initTypeorm() {\n"
                "  return new DataSource({ type: 'mssql' });\n"
                "}\n"
                "function initDynamic(cfg) {\n"
                "  return knex({ client: cfg.client });\n"
                "}\n"
            )
        },
        name="sql-dialects",
    )
    edges = _boundary_edges(graph)
    targets = {t for _, t, _ in edges}
    assert {"ds:sqlite", "ds:postgres", "ds:mariadb", "ds:sqlserver"} <= targets, edges
    assert not any("initDynamic" in s and t == "ds:sqlite" for s, t, _ in edges)


def test_call_arg_nested_and_shadowing_kwargs(tmp_path: Path) -> None:
    """Nested object properties and unrelated kwargs must not shadow real dialect/service args."""
    graph = _index(
        tmp_path,
        {
            "db.js": (
                "const { DataSource } = require('typeorm');\n"
                "\n"
                "function nestedTypeBeforeTopLevel() {\n"
                "  return new DataSource({ cache: { type: 'redis' }, type: 'postgres' });\n"
                "}\n"
                "function nestedClientShadow() {\n"
                "  return new DataSource({ type: 'postgres', extra: { client: 'sqlite3' } });\n"
                "}\n"
                "function unrelatedTopLevelClient() {\n"
                "  return new DataSource({ client: 'my-app', type: 'mssql' });\n"
                "}\n"
            ),
            "aws.py": (
                "import boto3\n"
                "\n"
                "def positional_with_unrelated_kwarg():\n"
                '    ddb = boto3.client("dynamodb", type="custom")\n'
                '    ddb.put_item(TableName="users", Item={})\n'
                "\n"
                "def second_matching_kwarg():\n"
                '    sqs = boto3.client(type="custom", service_name="sqs")\n'
                '    sqs.send_message(QueueUrl="q", MessageBody="hi")\n'
            ),
        },
        name="shadowing",
    )
    edges = _boundary_edges(graph)
    assert any("nestedTypeBeforeTopLevel" in s and t == "ds:postgres" for s, t, _ in edges), edges
    assert any("nestedClientShadow" in s and t == "ds:postgres" for s, t, _ in edges), edges
    assert not any("nestedClientShadow" in s and t == "ds:sqlite" for s, t, _ in edges), edges
    assert any("unrelatedTopLevelClient" in s and t == "ds:sqlserver" for s, t, _ in edges), edges
    assert any(
        "positional_with_unrelated_kwarg" in s and t == "ds:dynamodb" for s, t, _ in edges
    ), edges
    assert any("second_matching_kwarg" in s and t == "ds:sqs" for s, t, _ in edges), edges


def test_call_arg_line_comment_in_multiline_object(tmp_path: Path) -> None:
    """A ``//`` comment line inside a multi-line config object must not hide the dialect key."""
    graph = _index(
        tmp_path,
        {
            "db.js": (
                "const knex = require('knex');\n"
                "\n"
                "function commentedOutClient() {\n"
                "  return knex({\n"
                "    // client: 'pg',\n"
                "    client: 'mysql2',\n"
                "  });\n"
                "}\n"
            )
        },
        name="line-comment",
    )
    edges = _boundary_edges(graph)
    assert any("commentedOutClient" in s and t == "ds:mysql" for s, t, _ in edges), edges
    assert not any("commentedOutClient" in s and t == "ds:postgres" for s, t, _ in edges), edges
