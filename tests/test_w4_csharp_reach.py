# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.reach import query_reach


def _index_repo(repo: Path, cache: Path) -> sqlite3.Connection:
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    db_path = next((cache / "repos").glob("*/index.db"))
    return sqlite3.connect(db_path)


def _csproj(sdk: str, root_ns: str, refs: tuple[str, ...] = ()) -> str:
    ref_xml = "".join(f'<ProjectReference Include="{r}" />' for r in refs)
    group = f"<ItemGroup>{ref_xml}</ItemGroup>" if ref_xml else ""
    return (
        f'<Project Sdk="{sdk}">'
        f"<PropertyGroup><RootNamespace>{root_ns}</RootNamespace></PropertyGroup>"
        f"{group}</Project>"
    )


def _sln_entry(name: str, rel_csproj: str, guid: str) -> str:
    return (
        f'Project("{{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}}") = '
        f'"{name}", "{rel_csproj}", "{guid}"\nEndProject\n'
    )


def test_cross_unit_property_chain_and_fromservices_lambda_reach(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    contracts = repo / "Contracts"
    services = repo / "Services"
    api = repo / "API"
    for d in (contracts, services, api):
        d.mkdir(parents=True)

    (repo / "App.sln").write_text(
        _sln_entry(
            "Contracts", "Contracts/Contracts.csproj", "{11111111-1111-1111-1111-111111111111}"
        )
        + _sln_entry(
            "Services", "Services/Services.csproj", "{22222222-2222-2222-2222-222222222222}"
        )
        + _sln_entry("API", "API/API.csproj", "{33333333-3333-3333-3333-333333333333}"),
        encoding="utf-8",
    )
    (contracts / "Contracts.csproj").write_text(
        _csproj("Microsoft.NET.Sdk", "Contracts"), encoding="utf-8"
    )
    (services / "Services.csproj").write_text(
        _csproj("Microsoft.NET.Sdk", "Services", ("../Contracts/Contracts.csproj",)),
        encoding="utf-8",
    )
    (api / "API.csproj").write_text(
        _csproj("Microsoft.NET.Sdk.Web", "API", ("../Contracts/Contracts.csproj",)),
        encoding="utf-8",
    )

    (contracts / "Interfaces.cs").write_text(
        "using System;\n"
        "namespace Contracts;\n"
        "public interface IAccountService\n"
        "{\n"
        "    string Get(Guid id);\n"
        "}\n"
        "public interface IServiceManager\n"
        "{\n"
        "    IAccountService AccountService { get; }\n"
        "}\n",
        encoding="utf-8",
    )
    (services / "AccountService.cs").write_text(
        "using System;\n"
        "using Contracts;\n"
        "namespace Services;\n"
        "public class AccountService : IAccountService\n"
        "{\n"
        "    public string Get(Guid id) => id.ToString();\n"
        "}\n",
        encoding="utf-8",
    )
    (api / "Program.cs").write_text(
        "using System;\n"
        "using Contracts;\n"
        "using Microsoft.AspNetCore.Builder;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        'app.MapGet("/a", ([FromRoute] Guid id, [FromServices] IServiceManager sm) =>\n'
        "    sm.AccountService.Get(id));\n"
        'app.MapGet("/bad", (unknown) => unknown.Get(Guid.NewGuid()));\n'
        "app.Run();\n",
        encoding="utf-8",
    )

    with _index_repo(repo, tmp_path / "cache") as conn:
        reach = query_reach(conn, "Services.AccountService.Get")
        routes = {c["entrypoint"]["route_or_trigger"] for c in reach.get("chains", [])}
        assert "/a" in routes
        assert "/bad" not in routes

        ep_a = conn.execute(
            "SELECT symbol_fqname, block_end_line FROM entrypoints WHERE route_or_trigger = '/a'"
        ).fetchone()
        assert ep_a is not None
        assert ep_a[0] is not None and "#L" in ep_a[0]
        assert ep_a[1] is not None


def test_minimal_api_static_endpoints_class_and_multi_program_no_collision(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    api = repo / "API"
    blazor = repo / "Blazor"
    for d in (api, blazor):
        d.mkdir(parents=True)

    (repo / "Multi.sln").write_text(
        _sln_entry("API", "API/API.csproj", "{11111111-1111-1111-1111-111111111111}")
        + _sln_entry("Blazor", "Blazor/Blazor.csproj", "{22222222-2222-2222-2222-222222222222}"),
        encoding="utf-8",
    )
    (api / "API.csproj").write_text(_csproj("Microsoft.NET.Sdk.Web", "API"), encoding="utf-8")
    (blazor / "Blazor.csproj").write_text(
        _csproj("Microsoft.NET.Sdk.Web", "Blazor"), encoding="utf-8"
    )

    (api / "Endpoints.cs").write_text(
        "using System;\n"
        "using Microsoft.AspNetCore.Builder;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Microsoft.AspNetCore.Routing;\n"
        "namespace API;\n"
        "public interface IOrderService\n"
        "{\n"
        "    string Fetch(Guid id);\n"
        "}\n"
        "public class OrderService : IOrderService\n"
        "{\n"
        "    public string Fetch(Guid id) => id.ToString();\n"
        "}\n"
        "public static class Endpoints\n"
        "{\n"
        "    public static void Map(IEndpointRouteBuilder app)\n"
        "    {\n"
        '        app.MapGet("/orders/{id}",\n'
        "            ([FromRoute] Guid id, [FromServices] IOrderService svc) =>\n"
        "            {\n"
        "                return svc.Fetch(id);\n"
        "            });\n"
        '        app.MapPost("/orders/noop", (untyped) => untyped.Fetch(Guid.NewGuid()));\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (api / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "using API;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        "Endpoints.Map(app);\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (blazor / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        'app.MapGet("/ui/ping", () => "pong");\n'
        "app.Run();\n",
        encoding="utf-8",
    )

    with _index_repo(repo, tmp_path / "cache") as conn:
        mains = conn.execute(
            "SELECT file_path, symbol_fqname FROM entrypoints "
            "WHERE kind = 'main' ORDER BY file_path"
        ).fetchall()
        assert len(mains) == 2
        assert mains[0][1] != mains[1][1]
        assert mains[0][1].endswith("Program.<Main>$")
        assert mains[1][1].endswith("Program.<Main>$")

        reach = query_reach(conn, "API.OrderService.Fetch")
        routes = {c["entrypoint"]["route_or_trigger"] for c in reach.get("chains", [])}
        assert "/orders/{id}" in routes
        assert "/orders/noop" not in routes
