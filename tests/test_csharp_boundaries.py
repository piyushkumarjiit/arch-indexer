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


def _index_csharp_repo(tmp_path: Path, files: dict[str, str]) -> dict:
    repo = tmp_path / "cs-probe"
    repo.mkdir()
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    return load_graph(repo / "docs" / "graph.json")


def _sink_ids(graph: dict) -> set[str]:
    return {b["id"] for b in graph.get("external_sinks", [])}


@pytest.mark.parametrize(
    ("name", "body", "using_line", "implicit_usings"),
    [
        (
            "cs-direct",
            "  public async Task<string> Pay() {\n"
            "    var client = new HttpClient();\n"
            '    return await client.GetStringAsync("https://api.acmebilling.io/pay");\n'
            "  }",
            "using System.Net.Http;\n",
            False,
        ),
        (
            "cs-injected",
            "  private readonly HttpClient _http;\n"
            "  public Billing(HttpClient http) { _http = http; }\n"
            '  public Task<string> Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");',
            "using System.Net.Http;\n",
            False,
        ),
        (
            "cs-implicit-using",
            "  private static readonly HttpClient client = new HttpClient();\n"
            '  public Task<string> Pay() => client.GetStringAsync("https://api.acmebilling.io/pay");',
            "",
            True,
        ),
        (
            "cs-factory",
            "  private readonly IHttpClientFactory _f;\n"
            "  public Billing(IHttpClientFactory f) { _f = f; }\n"
            "  public Task<string> Pay() {\n"
            "    var x = _f.CreateClient();\n"
            '    return x.GetStringAsync("https://api.acmebilling.io/pay");\n'
            "  }",
            "using System.Net.Http;\n",
            False,
        ),
        (
            "cs-constant",
            '  private const string Base = "https://api.acmebilling.io";\n'
            "  private readonly HttpClient _http;\n"
            "  public Billing(HttpClient http) { _http = http; }\n"
            '  public Task<string> Pay() => _http.GetStringAsync(Base + "/pay");',
            "using System.Net.Http;\n",
            False,
        ),
    ],
    ids=["cs-direct", "cs-injected", "cs-implicit-using", "cs-factory", "cs-constant"],
)
def test_csharp_httpclient_probes(
    tmp_path: Path,
    name: str,
    body: str,
    using_line: str,
    implicit_usings: bool,
) -> None:
    implicit_tag = "<ImplicitUsings>enable</ImplicitUsings>" if implicit_usings else ""
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        f"<PropertyGroup><TargetFramework>net8.0</TargetFramework>{implicit_tag}</PropertyGroup>"
        "</Project>"
    )
    cs_src = f"{using_line}namespace A;\npublic class Billing {{\n{body}\n}}\n"
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": cs_src})
    sinks = _sink_ids(graph)
    assert "ext:host:api.acmebilling.io" in sinks, f"{name}: got sinks={sinks}"


def test_csharp_httpclient_primary_constructor_and_base_address(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>"
    )
    cs_src = (
        "namespace A;\n"
        "public class Billing(HttpClient http) {\n"
        "  public Task<string> Pay() {\n"
        '    http.BaseAddress = new Uri("https://api.acmebilling.io");\n'
        '    return http.GetStringAsync("/pay");\n'
        "  }\n"
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": cs_src})
    assert "ext:host:api.acmebilling.io" in _sink_ids(graph)


def test_csharp_httpclient_base_address_in_ctor(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"
    )
    cs_src = (
        "using System;\n"
        "using System.Net.Http;\n"
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) {\n"
        "    _http = http;\n"
        '    _http.BaseAddress = new Uri("https://api.acmebilling.io");\n'
        "  }\n"
        '  public Task<string> Pay() => _http.GetStringAsync("/pay");\n'
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": cs_src})
    assert "ext:host:api.acmebilling.io" in _sink_ids(graph)


def test_csharp_httpclient_unknown_host_not_guessed(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"
    )
    cs_src = (
        "using System.Net.Http;\n"
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        "  public Task<string> Pay(string url) => _http.GetStringAsync(url);\n"
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": cs_src})
    sinks = _sink_ids(graph)
    assert "ext:http" in sinks
    assert not any(s.startswith("ext:host:") for s in sinks)


def test_csharp_httpclient_without_using_or_implicit_usings_ignored(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"
    )
    cs_src = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        '  public Task<string> Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": cs_src})
    assert _sink_ids(graph) == set()


def test_csharp_project_class_named_httpclient_no_outside_call(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>"
    )
    local_client = (
        "namespace A;\n"
        "public class HttpClient {\n"
        '  public string GetStringAsync(string url) => "";\n'
        "}\n"
    )
    billing = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http = new HttpClient();\n"
        '  public string Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "}\n"
    )
    graph = _index_csharp_repo(
        tmp_path,
        {"a.csproj": csproj, "HttpClient.cs": local_client, "Billing.cs": billing},
    )
    assert _sink_ids(graph) == set()


def test_csharp_httpclient_in_test_project_not_counted(tmp_path: Path) -> None:
    app_csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>"
    )
    app_cs = "namespace App;\npublic class Empty {}\n"
    test_csproj = (
        '<Project Sdk="Microsoft.NET.Sdk">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
        "<IsTestProject>true</IsTestProject><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>"
        "</Project>"
    )
    test_cs = (
        "namespace App.Tests;\n"
        "public class ClientTests {\n"
        "  public async Task TestPay() {\n"
        "    var client = new HttpClient();\n"
        '    await client.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "  }\n"
        "}\n"
    )
    graph = _index_csharp_repo(
        tmp_path,
        {
            "App/App.csproj": app_csproj,
            "App/Empty.cs": app_cs,
            "App.Tests/App.Tests.csproj": test_csproj,
            "App.Tests/ClientTests.cs": test_cs,
        },
    )
    assert _sink_ids(graph) == set()


@pytest.mark.parametrize(
    ("name", "call_expr"),
    [
        ("post-json", '_http.PostAsJsonAsync("https://api.acmebilling.io/pay", 1)'),
        ("get-json", '_http.GetFromJsonAsync<string>("https://api.acmebilling.io/pay")'),
        (
            "send-sync",
            '_http.Send(new HttpRequestMessage(HttpMethod.Get, "https://api.acmebilling.io/pay"))',
        ),
    ],
    ids=["post-json", "get-json", "send-sync"],
)
def test_csharp_httpclient_json_extensions_and_send(
    tmp_path: Path, name: str, call_expr: str
) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>"
    )
    cs_src = (
        "using System.Net.Http.Json;\n"
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        f"  public object Pay() => {call_expr};\n"
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": cs_src})
    assert "ext:host:api.acmebilling.io" in _sink_ids(graph), f"{name}: got {_sink_ids(graph)}"


def test_csharp_httpclient_global_usings_file(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"
    )
    global_usings = "global using System.Net.Http;\n"
    billing = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        '  public Task<string> Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "}\n"
    )
    graph = _index_csharp_repo(
        tmp_path,
        {"a.csproj": csproj, "Billing.cs": billing, "GlobalUsings.cs": global_usings},
    )
    assert "ext:host:api.acmebilling.io" in _sink_ids(graph)


def test_csharp_httpclient_csproj_using_item(tmp_path: Path) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>"
        '<ItemGroup><Using Include="System.Net.Http" /></ItemGroup>'
        "</Project>"
    )
    billing = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        '  public Task<string> Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": billing})
    assert "ext:host:api.acmebilling.io" in _sink_ids(graph)


def test_csharp_httpclient_directory_build_props_implicit_usings(tmp_path: Path) -> None:
    root_props = (
        "<Project>\n"
        "  <PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>\n"
        "</Project>\n"
    )
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"
    )
    billing = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        '  public Task<string> Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "}\n"
    )
    graph = _index_csharp_repo(
        tmp_path,
        {
            "Directory.Build.props": root_props,
            "src/App/App.csproj": csproj,
            "src/App/Billing.cs": billing,
        },
    )
    assert "ext:host:api.acmebilling.io" in _sink_ids(graph)


def test_csharp_httpclient_local_base_address_does_not_leak_to_sibling_method(
    tmp_path: Path,
) -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk.Web">'
        "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
        "<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>"
    )
    billing = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly IHttpClientFactory _f;\n"
        "  public Billing(IHttpClientFactory f) { _f = f; }\n"
        "  public Task<string> MethodA() {\n"
        "    var client = new HttpClient();\n"
        '    client.BaseAddress = new Uri("https://a.example.com");\n'
        '    return client.GetStringAsync("/pay");\n'
        "  }\n"
        "  public Task<string> MethodB(string path) {\n"
        '    var client = _f.CreateClient("other");\n'
        "    return client.GetStringAsync(path);\n"
        "  }\n"
        "}\n"
    )
    graph = _index_csharp_repo(tmp_path, {"a.csproj": csproj, "Billing.cs": billing})
    edges = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("sym:A.Billing.MethodA", "ext:host:a.example.com", "http_request") in edges
    assert ("sym:A.Billing.MethodB", "ext:host:a.example.com", "http_request") not in edges
    assert ("sym:A.Billing.MethodB", "ext:http", "http_request") in edges


def test_csharp_global_using_change_updates_unchanged_files_on_incremental_index(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>",
        encoding="utf-8",
    )
    (repo / "Billing.cs").write_text(
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly HttpClient _http;\n"
        "  public Billing(HttpClient http) { _http = http; }\n"
        '  public Task<string> Pay() => _http.GetStringAsync("https://api.acmebilling.io/pay");\n'
        "}\n",
        encoding="utf-8",
    )
    usings = repo / "Usings.cs"
    usings.write_text("// none\n", encoding="utf-8")

    def sinks(*extra: str) -> set[str]:
        args = ["index", str(repo), "--offline", "--cache-dir", str(tmp_path / "cache"), *extra]
        assert main(args) in (0, 2)
        return _sink_ids(load_graph(repo / "docs" / "graph.json"))

    host = "ext:host:api.acmebilling.io"
    assert host not in sinks("--force-full")
    usings.write_text("global using System.Net.Http;\n", encoding="utf-8")
    assert host in sinks()
    usings.write_text("// none\n", encoding="utf-8")
    assert host not in sinks()
    usings.write_text("global using System.Net.Http;\n", encoding="utf-8")
    assert host in sinks()
    usings.unlink()
    assert host not in sinks()


_IMPLICIT_USINGS_CSPROJ = (
    '<Project Sdk="Microsoft.NET.Sdk.Web">'
    "<PropertyGroup><TargetFramework>net8.0</TargetFramework>"
    "<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>"
)


def _http_targets(graph: dict) -> dict[str, set[str]]:
    targets: dict[str, set[str]] = {}
    for edge in graph["edges"]:
        if edge["kind"] == "http_request":
            targets.setdefault(edge["source"], set()).add(edge["target"])
    return targets


def test_csharp_local_object_initializer_does_not_leak_to_sibling_method(tmp_path: Path) -> None:
    billing = (
        "namespace A;\n"
        "public class Billing {\n"
        "  private readonly IHttpClientFactory _f;\n"
        "  public Billing(IHttpClientFactory f) { _f = f; }\n"
        "  public Task<string> MethodA() {\n"
        '    var client = new HttpClient { BaseAddress = new Uri("https://a.example.com") };\n'
        '    return client.GetStringAsync("/pay");\n'
        "  }\n"
        "  public Task<string> MethodB(string path) {\n"
        '    var client = _f.CreateClient("other");\n'
        "    return client.GetStringAsync(path);\n"
        "  }\n"
        "}\n"
    )
    graph = _index_csharp_repo(
        tmp_path, {"a.csproj": _IMPLICIT_USINGS_CSPROJ, "Billing.cs": billing}
    )
    targets = _http_targets(graph)
    assert targets["sym:A.Billing.MethodA"] == {"ext:host:a.example.com"}
    assert targets["sym:A.Billing.MethodB"] == {"ext:http"}


def test_csharp_base_url_field_counts_only_where_it_is_used(tmp_path: Path) -> None:
    body = (
        "namespace A;\n"
        "public class {name} {{\n"
        '  private const string BaseUrl = "https://{host}";\n'
        "  private readonly HttpClient _http;\n"
        "  public {name}(HttpClient http) {{ _http = http; {setup} }}\n"
        "  public Task<string> Versions() => _http.GetStringAsync(BaseUrl + {quoted});\n"
        "  public Task<string> Other(string url) => _http.GetStringAsync(url);\n"
        "}}\n"
    )
    graph = _index_csharp_repo(
        tmp_path,
        {
            "a.csproj": _IMPLICIT_USINGS_CSPROJ,
            "Loose.cs": body.format(
                name="Loose", host="loose.example.com", setup="", quoted='"/v"'
            ),
            "Bound.cs": body.format(
                name="Bound",
                host="bound.example.com",
                setup="_http.BaseAddress = new Uri(BaseUrl);",
                quoted='"/v"',
            ),
        },
    )
    targets = _http_targets(graph)
    assert targets["sym:A.Loose.Versions"] == {"ext:host:loose.example.com"}
    assert targets["sym:A.Loose.Other"] == {"ext:http"}
    assert targets["sym:A.Bound.Versions"] == {"ext:host:bound.example.com"}
    assert targets["sym:A.Bound.Other"] == {"ext:host:bound.example.com"}
