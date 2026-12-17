# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for NuGet/C# boundary rules and EF Core DbContext repository edges."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.cli import main
from arch_indexer.graph import load_graph
from arch_indexer.graph_rules import classify_token_rule


@pytest.mark.parametrize(
    ("token", "expected_boundary", "expected_kind", "expected_canonical"),
    [
        ("Microsoft.EntityFrameworkCore", "datastore", "sql", "efcore"),
        ("Microsoft.EntityFrameworkCore.DbSet<Order>", "datastore", "sql", "efcore"),
        ("Microsoft.EntityFrameworkCore.SqlServer", "datastore", "sql", "sqlserver"),
        ("Microsoft.EntityFrameworkCore.Sqlite", "datastore", "sql", "sqlite"),
        ("Dapper", "datastore", "sql", "dapper"),
        ("Dapper.SqlMapper.QueryAsync", "datastore", "sql", "dapper"),
        ("Npgsql", "datastore", "sql", "postgres"),
        ("Npgsql.EntityFrameworkCore.PostgreSQL", "datastore", "sql", "postgres"),
        ("Microsoft.Data.SqlClient.SqlConnection", "datastore", "sql", "sqlserver"),
        ("System.Data.SqlClient.SqlConnection", "datastore", "sql", "sqlserver"),
        ("Microsoft.Data.Sqlite.SqliteConnection", "datastore", "sql", "sqlite"),
        ("System.Data.SQLite.SQLiteConnection", "datastore", "sql", "sqlite"),
        ("Pomelo.EntityFrameworkCore.MySql", "datastore", "sql", "mysql"),
        ("MySqlConnector.MySqlConnection", "datastore", "sql", "mysql"),
        ("StackExchange.Redis.ConnectionMultiplexer", "datastore", "cache", "redis"),
        ("MongoDB.Driver.MongoClient", "datastore", "nosql", "mongodb"),
        ("MassTransit.IPublishEndpoint", "datastore", "queue", "masstransit"),
        ("RabbitMQ.Client.ConnectionFactory", "datastore", "queue", "rabbitmq"),
        ("Azure.Storage.Blobs.BlobServiceClient", "datastore", "filesystem", "azure-blob"),
        ("AWSSDK.S3", "datastore", "filesystem", "s3"),
        ("Amazon.S3.AmazonS3Client", "datastore", "filesystem", "s3"),
        ("Grpc.Net.Client.GrpcChannel", "sink", "grpc", "grpc"),
        ("System.Net.Http.HttpClient", "sink", "http_api", "http"),
        ("Microsoft.Extensions.Http", "sink", "http_api", "http"),
        ("SendGrid.SendGridClient", "sink", "smtp", "sendgrid"),
        ("MailKit.Net.Smtp.SmtpClient", "sink", "smtp", "smtp"),
    ],
)
def test_nuget_boundary_classification_positive(
    token: str,
    expected_boundary: str,
    expected_kind: str,
    expected_canonical: str,
) -> None:
    hit = classify_token_rule(token, ecosystem="nuget")
    assert hit is not None, f"Expected NuGet boundary match for {token!r}"
    assert (hit[0], hit[1], hit[2]) == (expected_boundary, expected_kind, expected_canonical)


@pytest.mark.parametrize(
    "token",
    [
        "Acme.EntityFrameworkCore.Wrapper",
        "Acme.DapperHelper.Query",
        "Acme.NpgsqlHelper.Connect",
        "Acme.CacheHelper.Get",
        "Acme.DocumentHelper.Find",
        "Acme.MassTransitHelper.Publish",
        "Acme.RabbitHelper.Send",
        "Acme.AzureBlobHelper.Upload",
        "Acme.S3Helper.Upload",
        "Acme.GrpcHelper.Connect",
        "Acme.HttpClientHelper.Get",
        "Acme.SendGridHelper.Send",
        "Acme.MailKitHelper.Send",
    ],
)
def test_nuget_boundary_classification_negative(token: str) -> None:
    assert classify_token_rule(token, ecosystem="nuget") is None


def test_csharp_csproj_packages_and_efcore_dbcontext_edges(tmp_path: Path) -> None:
    repo = tmp_path / "cs-app"
    repo.mkdir()
    (repo / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <ItemGroup>\n"
        '    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />\n'
        '    <PackageReference Include="Npgsql" Version="8.0.0" />\n'
        '    <PackageReference Include="StackExchange.Redis" Version="2.7.0" />\n'
        '    <PackageReference Include="MassTransit" Version="8.2.0" />\n'
        '    <PackageReference Include="Azure.Storage.Blobs" Version="12.19.0" />\n'
        '    <PackageReference Include="Grpc.Net.Client" Version="2.60.0" />\n'
        '    <PackageReference Include="SendGrid" Version="9.29.0" />\n'
        '    <PackageReference Include="MailKit" Version="4.4.0" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (repo / "AppDbContext.cs").write_text(
        "using Microsoft.EntityFrameworkCore;\n"
        "namespace MyApp;\n"
        "public class AppDbContext : DbContext {\n"
        "    public void Save() {}\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "OrderService.cs").write_text(
        "namespace MyApp;\n"
        "public class OrderService {\n"
        "    private readonly AppDbContext _db;\n"
        "    public OrderService(AppDbContext db) { _db = db; }\n"
        "    public void CreateOrder() { _db.Save(); }\n"
        "}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    ds_ids = {d["id"] for d in graph["data_stores"]}
    assert "ds:efcore" in ds_ids

    edges = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("sym:MyApp.OrderService.CreateOrder", "ds:efcore", "writes") in edges
    assert ("sym:MyApp.OrderService.OrderService", "ds:efcore", "writes") not in edges

    from arch_indexer.dependencies import build_dependencies, discover_manifests

    manifests = discover_manifests(repo, ["App.csproj"])
    deps = build_dependencies([], [], manifests)
    by_pkg = {p["package"]: p for p in deps["packages"]}
    for pkg, expected_rule_id, expected_kind in (
        ("microsoft.entityframeworkcore", "builtin:nuget.efcore", "sql"),
        ("npgsql", "builtin:nuget.npgsql", "sql"),
        ("stackexchange.redis", "builtin:nuget.stackexchange.redis", "cache"),
        ("masstransit", "builtin:nuget.masstransit", "queue"),
        ("azure.storage.blobs", "builtin:nuget.azure.storage.blobs", "filesystem"),
        ("grpc.net.client", "builtin:nuget.grpc.net.client", "grpc"),
        ("sendgrid", "builtin:nuget.sendgrid", "smtp"),
        ("mailkit", "builtin:nuget.mailkit", "smtp"),
    ):
        assert pkg in by_pkg, f"Missing NuGet package {pkg} in dependencies.json"
        assert by_pkg[pkg]["ecosystem"] == "nuget"
        classification = by_pkg[pkg]["classification"]
        assert classification is not None, f"Missing classification for {pkg}"
        assert classification["rule_id"] == expected_rule_id
        assert classification["kind"] == expected_kind
