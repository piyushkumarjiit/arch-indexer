# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _reach_chains(repo: Path, cache: Path, target: str) -> tuple[sqlite3.Connection, list[dict]]:
    assert run_index(repo, cache_dir=cache, offline=True) in (0, 2)
    conn = sqlite3.connect(str(next((cache / "repos").glob("*/index.db"))))
    conn.row_factory = sqlite3.Row
    return conn, query_reach(conn, target).get("chains", [])


def test_di_ctor_props_null_forgiving_and_lambda(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    (repo / "Service.cs").write_text(
        "namespace App;\n"
        "public interface IWorker { Task RunAsync(CancellationToken ct); }\n"
        "public class Worker : IWorker {\n"
        "    public Task RunAsync(CancellationToken ct) => Task.CompletedTask;\n"
        "}\n"
        "public class Coordinator {\n"
        "    private readonly IWorker? _worker;\n"
        "    public IWorker WorkerProp { get; }\n"
        "    public Coordinator(IWorker worker) {\n"
        "        _worker = worker;\n"
        "        this.WorkerProp = worker ?? throw new ArgumentNullException();\n"
        "    }\n"
        "    public Task ExecuteAsync(CancellationToken ct) =>\n"
        "        RunGuarded(c => _worker!.RunAsync(c), ct);\n"
        "    private Task RunGuarded(Func<CancellationToken, Task> fn, "
        "CancellationToken ct) => fn(ct);\n"
        "}\n"
    )
    (repo / "Program.cs").write_text(
        "using App;\n"
        "var coord = new Coordinator(new Worker());\n"
        "await coord.ExecuteAsync(CancellationToken.None);\n"
    )
    conn, chains = _reach_chains(repo, tmp_path / "cache", "App.Worker.RunAsync")
    conn.close()
    assert any(c["entrypoint"]["route_or_trigger"] == "Program" for c in chains)


def test_program_cs_extensions_and_empty_global_stmt(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "Infra").mkdir(parents=True)
    (repo / "Web").mkdir(parents=True)
    (repo / "Infra" / "Infra.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    (repo / "Web" / "Web.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n')
    (repo / "Infra" / "IEmptyMarker.cs").write_text(
        "namespace App.Infra;\npublic interface IEmptyMarker;\n"
    )
    (repo / "Infra" / "Extensions.cs").write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "using Microsoft.Extensions.DependencyInjection;\n"
        "namespace App.Infra;\n"
        "public static class Extensions {\n"
        "    public static void AddInfra(this IServiceCollection services) {}\n"
        "    public static async Task InitDbAsync(this WebApplication app) {\n"
        "        using var scope = app.Services.CreateScope();\n"
        "        var init = scope.ServiceProvider.GetRequiredService<DbInit>();\n"
        "        await init.SeedAsync();\n"
        "    }\n"
        "}\n"
        "public class DbInit { public Task SeedAsync() => Task.CompletedTask; }\n"
    )
    (repo / "Web" / "Program.cs").write_text(
        "using App.Infra;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddInfra();\n"
        "var app = builder.Build();\n"
        "await app.InitDbAsync();\n"
    )
    conn, add_chains = _reach_chains(repo, tmp_path / "cache", "App.Infra.Extensions.AddInfra")
    seed_chains = query_reach(conn, "App.Infra.DbInit.SeedAsync").get("chains", [])
    mains = [
        tuple(r)
        for r in conn.execute(
            "SELECT file_path, route_or_trigger FROM entrypoints WHERE kind = 'main'"
        ).fetchall()
    ]
    conn.close()
    assert mains == [("Web/Program.cs", "Program")]
    assert add_chains and seed_chains


def test_task_unwrap_method_return_and_parent_namespace(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "Lib").mkdir(parents=True)
    (repo / "App").mkdir(parents=True)
    (repo / "Lib" / "Lib.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    (repo / "App" / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n')
    (repo / "Lib" / "Helper.cs").write_text(
        "namespace MyApp.Classes;\n"
        "public static class Helper { public static void Ping() {} }\n"
        "public class InnerService { public void Work() { Helper.Ping(); } }\n"
    )
    (repo / "App" / "MyController.cs").write_text(
        "using System.Threading.Tasks;\nusing Microsoft.AspNetCore.Mvc;\nusing MyApp.Classes;\n"
        "namespace MyApp.Controllers;\n"
        '[ApiController]\n[Route("api/[controller]")]\n'
        "public class MyController : ControllerBase {\n"
        "    private Task<InnerService> GetInnerAsync() => Task.FromResult(new InnerService());\n"
        '    [HttpGet("run")]\n'
        "    public async Task Run() {\n"
        "        var svc = await GetInnerAsync();\n"
        "        svc.Work();\n"
        "        Classes.Helper.Ping();\n"
        "    }\n"
        "}\n"
    )
    conn, work_chains = _reach_chains(repo, tmp_path / "cache", "MyApp.Classes.InnerService.Work")
    ping_chains = query_reach(conn, "MyApp.Classes.Helper.Ping").get("chains", [])
    conn.close()
    assert any(c["entrypoint"]["route_or_trigger"] == "/api/My/run" for c in work_chains)
    assert any(c["entrypoint"]["route_or_trigger"] == "/api/My/run" for c in ping_chains)
