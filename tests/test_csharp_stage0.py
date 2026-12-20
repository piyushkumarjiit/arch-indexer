# SPDX-License-Identifier: FSL-1.1-ALv2
"""Stage 0 C# tests: [ApiVersion] route expansion and EF migrations evidence check."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.bench.score import normalize_route_path
from arch_indexer.cli import main
from arch_indexer.indexer import run_index
from arch_indexer.plugins.csharp_plugin import CSharpPlugin


def test_csharp_api_version_expansion(tmp_path: Path) -> None:
    (tmp_path / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "ItemsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[ApiVersion("1.0")]\n'
        '[ApiVersion("1.1")]\n'
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class ItemsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult GetAll() => Ok();\n\n"
        '    [HttpGet("{id}")]\n'
        '    [MapToApiVersion("1.1")]\n'
        "    public IActionResult GetById(int id) => Ok();\n\n"
        '    [HttpGet("~/api/items/ping")]\n'
        "    [ApiVersionNeutral]\n"
        "    public IActionResult Ping() => Ok();\n"
        "}\n\n"
        "[ApiController]\n"
        "[ApiVersionNeutral]\n"
        '[Route("api/[controller]")]\n'
        "public class HealthController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])

    http_routes = {
        (ep["method"], ep["route_or_trigger"]) for ep in result.entrypoints if ep["kind"] == "http"
    }
    assert ("GET", "/api/v1.0/Items") in http_routes
    assert ("GET", "/api/v1.1/Items") in http_routes
    assert ("GET", "/api/v1.1/Items/{id}") in http_routes
    assert ("GET", "/api/v1.0/Items/{id}") not in http_routes
    assert ("GET", "/api/items/ping") in http_routes
    assert ("GET", "/api/Health") in http_routes
    assert not any("{version:apiVersion}" in route for _, route in http_routes)
    assert normalize_route_path("/api/v1.1/Items") == "/api/v1.1/Items"


def test_ef_migrations_evidence_check_exempts_real_and_flags_decoy(tmp_path: Path, capsys) -> None:
    (tmp_path / "App.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 12.00\n",
        encoding="utf-8",
    )

    api_dir = tmp_path / "src" / "Api"
    api_dir.mkdir(parents=True)
    (api_dir / "Api.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (api_dir / "HomeController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n\n"
        "namespace Api;\n\n"
        "[ApiController]\n"
        '[Route("api/[controller]")]\n'
        "public class HomeController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Index() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    real_mig = tmp_path / "src" / "App.Migrations"
    real_mig.mkdir(parents=True)
    (real_mig / "App.Migrations.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (real_mig / "20240101_InitialCreate.cs").write_text(
        "using Microsoft.EntityFrameworkCore.Migrations;\n\n"
        "namespace App.Migrations;\n\n"
        "public partial class InitialCreate : Migration\n"
        "{\n"
        "    protected override void Up(MigrationBuilder migrationBuilder) {}\n"
        "}\n",
        encoding="utf-8",
    )
    (real_mig / "20240101_InitialCreate.Designer.cs").write_text(
        "using Microsoft.EntityFrameworkCore.Migrations;\n\n"
        "namespace App.Migrations;\n\n"
        '[Migration("20240101_InitialCreate")]\n'
        "partial class InitialCreate\n"
        "{\n"
        "    protected override void BuildTargetModel() {}\n"
        "}\n",
        encoding="utf-8",
    )
    (real_mig / "AppDbContextModelSnapshot.cs").write_text(
        "using Microsoft.EntityFrameworkCore.Infrastructure;\n\n"
        "namespace App.Migrations;\n\n"
        "partial class AppDbContextModelSnapshot : ModelSnapshot\n"
        "{\n"
        "    protected override void BuildModel() {}\n"
        "}\n",
        encoding="utf-8",
    )

    decoy_mig = tmp_path / "src" / "Foo.Migrations"
    decoy_mig.mkdir(parents=True)
    (decoy_mig / "Foo.Migrations.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (decoy_mig / "NormalService.cs").write_text(
        "namespace Foo.Migrations;\n\n"
        "public class NormalService\n"
        "{\n"
        "    public int Compute(int x) => x + 1;\n"
        "}\n",
        encoding="utf-8",
    )

    mixed_mig = tmp_path / "src" / "Mixed.Migrations"
    mixed_mig.mkdir(parents=True)
    (mixed_mig / "Mixed.Migrations.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (mixed_mig / "20240102_Step.cs").write_text(
        "namespace Mixed.Migrations;\npublic partial class Step : Migration {}\n",
        encoding="utf-8",
    )
    (mixed_mig / "StrayHelper.cs").write_text(
        "namespace Mixed.Migrations;\npublic class StrayHelper { public void DoWork() {} }\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    rc = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)
    capsys.readouterr()

    check_rc = main(
        [
            "check-arch",
            str(tmp_path),
            "--ai-audit",
            "--format",
            "json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert check_rc in (0, 2, 3)
    report = json.loads(capsys.readouterr().out)
    dead_paths = {m["path"] for m in report.get("dead_modules", [])}

    assert "src/App.Migrations" not in dead_paths
    assert "src/Foo.Migrations" in dead_paths
    assert "src/Mixed.Migrations" in dead_paths


def test_csharp_api_version_inheritance_and_custom_param(tmp_path: Path) -> None:
    (tmp_path / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "Controllers.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        '[ApiVersion("2.0")]\n'
        '[Route("api/v{v:apiVersion}/[controller]")]\n'
        "public abstract class BaseApiController : ControllerBase {}\n\n"
        "public class OrdersController : BaseApiController\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        "}\n\n"
        "[ApiVersionNeutral]\n"
        '[Route("api/[controller]")]\n'
        "public class StatusController : BaseApiController\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Check() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    result = plugin.index_unit_tier2(units[0])
    http_routes = {
        (ep["method"], ep["route_or_trigger"]) for ep in result.entrypoints if ep["kind"] == "http"
    }
    assert ("GET", "/api/v2.0/Orders") in http_routes
    assert ("GET", "/api/Status") in http_routes
    assert not any("{v:apiVersion}" in route for _, route in http_routes)


def test_csharp_api_version_backslash_literal_and_ef_attr_brackets(tmp_path: Path, capsys) -> None:
    (tmp_path / "App.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 12.00\n",
        encoding="utf-8",
    )

    api_dir = tmp_path / "src" / "Api"
    api_dir.mkdir(parents=True)
    (api_dir / "Api.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (api_dir / "EscapedController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace Api;\n\n"
        "[ApiController]\n"
        '[ApiVersion(@"1\\2")]\n'
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class EscapedController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    api_unit = next(u for u in units if u.name == "Api" or "Api" in u.root)
    result = plugin.index_unit_tier2(api_unit)
    http_routes = {
        (ep["method"], ep["route_or_trigger"]) for ep in result.entrypoints if ep["kind"] == "http"
    }
    assert ("GET", "/api/v1\\2/Escaped") in http_routes

    global_mig = tmp_path / "src" / "Global.Migrations"
    global_mig.mkdir(parents=True)
    (global_mig / "Global.Migrations.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (global_mig / "20240103_Global.Designer.cs").write_text(
        "namespace Global.Migrations;\n\n"
        '[global::Microsoft.EntityFrameworkCore.Migrations.Migration("20240103_Global")]\n'
        "partial class GlobalStep {}\n",
        encoding="utf-8",
    )

    comma_decoy = tmp_path / "src" / "Comma.Migrations"
    comma_decoy.mkdir(parents=True)
    (comma_decoy / "Comma.Migrations.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (comma_decoy / "Runner.cs").write_text(
        "namespace Comma.Migrations;\n\n"
        "public class Runner\n"
        "{\n"
        "    public void Run(dynamic migrator)\n"
        "    {\n"
        '        Execute("step1", migrator.Migration("init"));\n'
        "    }\n"
        "    private void Execute(string name, object op) {}\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    capsys.readouterr()
    assert main(
        [
            "check-arch",
            str(tmp_path),
            "--ai-audit",
            "--format",
            "json",
            "--cache-dir",
            str(cache_dir),
        ]
    ) in (0, 2, 3)
    report = json.loads(capsys.readouterr().out)
    dead_paths = {m["path"] for m in report.get("dead_modules", [])}
    assert "src/Global.Migrations" not in dead_paths
    assert "src/Comma.Migrations" in dead_paths


def test_csharp_allow_anonymous_not_flagged_unprotected(tmp_path: Path, capsys) -> None:
    (tmp_path / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "AccountController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        '[ApiVersion("1.1")]\n'
        "[Authorize]\n"
        "public class AccountController : ControllerBase\n"
        "{\n"
        "    [HttpPost]\n"
        "    [AllowAnonymous]\n"
        '    [Route("Login2FA")]\n'
        "    public IActionResult Login2FA() => Ok();\n\n"
        "    [HttpPost]\n"
        "    [AllowAnonymous]\n"
        '    [Route("LoginRecoveryCode")]\n'
        "    public IActionResult LoginRecoveryCode() => Ok();\n\n"
        "    [HttpPost]\n"
        '    [Route("ChangePassword")]\n'
        "    public IActionResult ChangePassword() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "FirstSetupController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        '[ApiVersion("1.1")]\n'
        "[Authorize]\n"
        "public class FirstSetupController : ControllerBase\n"
        "{\n"
        "    [HttpPost]\n"
        "    [AllowAnonymous]\n"
        '    [Route("0")]\n'
        "    public IActionResult CreateAdmin() => Ok();\n\n"
        "    [HttpPost]\n"
        '    [Route("Reset")]\n'
        "    public IActionResult Reset() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "MixedController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[Route("api/[controller]")]\n'
        "public class MixedController : ControllerBase\n"
        "{\n"
        "    [HttpPost]\n"
        "    [Authorize]\n"
        '    [Route("Protected")]\n'
        "    public IActionResult Protected() => Ok();\n\n"
        "    [HttpPost]\n"
        '    [Route("ForgotAuth")]\n'
        "    public IActionResult ForgotAuth() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        'var api = app.MapGroup("/api/v1.1").RequireAuthorization();\n'
        'api.MapPost("/public-webhook-alt", () => "ok").AllowAnonymous();\n'
        'api.MapPost("/admin-action", () => "ok");\n'
        "app.Run();\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    capsys.readouterr()
    assert main(
        [
            "check-arch",
            str(tmp_path),
            "--ai-audit",
            "--format",
            "json",
            "--cache-dir",
            str(cache_dir),
        ]
    ) in (0, 2, 3)
    report = json.loads(capsys.readouterr().out)
    unprotected = {
        (r["method"], r["route"])
        for r in (report.get("ai_audit") or {}).get("unprotected_mutating_routes", [])
    }
    assert ("POST", "/api/v1.1/Account/Login2FA") not in unprotected
    assert ("POST", "/api/v1.1/Account/LoginRecoveryCode") not in unprotected
    assert ("POST", "/api/v1.1/FirstSetup/0") not in unprotected
    assert ("POST", "/api/v1.1/public-webhook-alt") not in unprotected
    assert ("POST", "/api/Mixed/ForgotAuth") in unprotected
