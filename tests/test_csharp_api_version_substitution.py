# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for C# API version substitution under SubstituteApiVersionInUrl."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.plugins.csharp_plugin import CSharpPlugin


def _write_csproj(root: Path, name: str = "App.csproj") -> None:
    (root / name).write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )


def _write_options(root: Path, body: str, filename: str = "ApiVersioningRegistration.cs") -> None:
    (root / filename).write_text(
        "using Asp.Versioning;\n\n"
        "namespace App;\n\n"
        "public static class ApiVersioningRegistration\n"
        "{\n"
        "    public static void Configure(dynamic options)\n"
        "    {\n"
        f"{body}\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )


def _http_routes(root: Path) -> set[tuple[str, str]]:
    plugin = CSharpPlugin()
    routes: set[tuple[str, str]] = set()
    for unit in plugin.detect(root):
        res = plugin.index_unit_tier2(unit)
        for ep in res.entrypoints:
            if ep["kind"] == "http":
                routes.add((ep["method"], ep["route_or_trigger"]))
    return routes


@pytest.mark.parametrize(
    ("attr_arg", "expected_ver"),
    [
        ("1.0", "1"),
        ('"1"', "1"),
        ("2.1", "2.1"),
        ("1.10", "1.1"),
        ('"2.10"', "2.10"),
        ('"1.0-beta"', "1-beta"),
        ("3, 0", "3"),
        ("2, 10", "2.10"),
        ("majorVersion: 2, minorVersion: 10", "2.10"),
        ("majorVersion: 3, minorVersion: 0", "3"),
        ("10.0", "10"),
        ('"2024-01-01"', "2024-01-01"),
        ('"2024-01-01.1.0"', "2024-01-01.1.0"),
    ],
)
def test_substitute_api_version_in_url_rewrites_versions(
    tmp_path: Path, attr_arg: str, expected_ver: str
) -> None:
    _write_csproj(tmp_path)
    _write_options(
        tmp_path,
        "        options.GroupNameFormat = \"'v'VVV\";\n"
        "        options.SubstituteApiVersionInUrl = true;",
    )
    (tmp_path / "ItemsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        f"[ApiVersion({attr_arg})]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class ItemsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    routes = _http_routes(tmp_path)
    assert routes == {("GET", f"/api/v{expected_ver}/Items")}


def test_substitute_absent_keeps_existing_output(tmp_path: Path) -> None:
    _write_csproj(tmp_path)
    (tmp_path / "ItemsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[ApiVersion("1.0-beta")]\n'
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class ItemsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    routes = _http_routes(tmp_path)
    assert routes == {
        ("GET", "/api/v1.0/Items"),
        ("GET", "/api/v1.0-beta/Items"),
    }


@pytest.mark.parametrize(
    "option_stmt",
    [
        "        options.SubstituteApiVersionInUrl = false;",
        "        var flag = true;\n        options.SubstituteApiVersionInUrl = flag;",
        "        options.SubstituteApiVersionInUrl = true;\n"
        '        options.SubstitutionFormat = "VV";',
    ],
)
def test_substitute_false_variable_or_custom_format_keeps_existing_output(
    tmp_path: Path, option_stmt: str
) -> None:
    _write_csproj(tmp_path)
    _write_options(tmp_path, option_stmt)
    (tmp_path / "ItemsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class ItemsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    assert _http_routes(tmp_path) == {("GET", "/api/v1.0/Items")}


def test_substitute_explicit_vvv_format_rewrites(tmp_path: Path) -> None:
    _write_csproj(tmp_path)
    _write_options(
        tmp_path,
        "        options.SubstituteApiVersionInUrl = true;\n"
        '        options.SubstitutionFormat = "VVV";',
    )
    (tmp_path / "ItemsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class ItemsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    assert _http_routes(tmp_path) == {("GET", "/api/v1/Items")}


def test_substitute_option_scoped_to_same_project(tmp_path: Path) -> None:
    proj_a = tmp_path / "ServiceA"
    proj_b = tmp_path / "ServiceB"
    proj_a.mkdir()
    proj_b.mkdir()
    _write_csproj(proj_a, "ServiceA.csproj")
    _write_csproj(proj_b, "ServiceB.csproj")
    _write_options(proj_a, "        options.SubstituteApiVersionInUrl = true;")

    ctrl = (
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{{version:apiVersion}}/[controller]")]\n'
        "public class {cls} : ControllerBase\n"
        "{{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}}\n"
    )
    (proj_a / "AlphaController.cs").write_text(ctrl.format(cls="AlphaController"), encoding="utf-8")
    (proj_b / "BetaController.cs").write_text(ctrl.format(cls="BetaController"), encoding="utf-8")

    assert _http_routes(tmp_path) == {
        ("GET", "/api/v1/Alpha"),
        ("GET", "/api/v1.0/Beta"),
    }


def test_substitute_deduplicates_1_and_1_0(tmp_path: Path) -> None:
    _write_csproj(tmp_path)
    _write_options(tmp_path, "        options.SubstituteApiVersionInUrl = true;")
    (tmp_path / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[ApiVersion("1")]\n'
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class OrdersController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    unit = plugin.detect(tmp_path)[0]
    res = plugin.index_unit_tier2(unit)
    http_eps = [ep for ep in res.entrypoints if ep["kind"] == "http"]
    assert len(http_eps) == 1
    assert (http_eps[0]["method"], http_eps[0]["route_or_trigger"]) == ("GET", "/api/v1/Orders")


def test_editing_options_file_refreshes_routes_to_match_cold_index(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_csproj(repo)
    _write_options(repo, "        options.SubstituteApiVersionInUrl = true;")
    (repo / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class OrdersController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache_inc"
    run_index(repo, offline=True, cache_dir=cache_dir)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path) as store:
        initial = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    assert initial == {("GET", "/api/v1/Orders")}

    _write_options(repo, "        options.SubstituteApiVersionInUrl = false;")
    run_index(repo, offline=True, cache_dir=cache_dir)
    with IndexStore(db_path) as store:
        incremental = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }

    # Compare against a fresh cold index of the edited repo.
    cold = tmp_path / "cold"
    cold.mkdir()
    _write_csproj(cold)
    _write_options(cold, "        options.SubstituteApiVersionInUrl = false;")
    (cold / "OrdersController.cs").write_text(
        (repo / "OrdersController.cs").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cold_cache = tmp_path / "cache_cold"
    run_index(cold, offline=True, cache_dir=cold_cache)
    with IndexStore(next(cold_cache.rglob("*.db"))) as store:
        cold_routes = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    assert incremental == cold_routes == {("GET", "/api/v1.0/Orders")}


def test_removing_all_options_tokens_in_other_namespace_refreshes_routes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_csproj(repo)
    (repo / "ApiVersioningRegistration.cs").write_text(
        "namespace App.Options;\n\n"
        "public static class ApiVersioningRegistration\n"
        "{\n"
        "    public static void Configure(dynamic options)\n"
        "    {\n"
        "        options.SubstituteApiVersionInUrl = true;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class OrdersController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache_inc"
    run_index(repo, offline=True, cache_dir=cache_dir)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path) as store:
        initial = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    assert initial == {("GET", "/api/v1/Orders")}

    (repo / "ApiVersioningRegistration.cs").write_text(
        "namespace App.Options;\n\n"
        "public static class ApiVersioningRegistration\n"
        "{\n"
        "    public static void Configure(dynamic options)\n"
        "    {\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, cache_dir=cache_dir)
    with IndexStore(db_path) as store:
        incremental = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }

    cold = tmp_path / "cold"
    cold.mkdir()
    _write_csproj(cold)
    (cold / "ApiVersioningRegistration.cs").write_text(
        (repo / "ApiVersioningRegistration.cs").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (cold / "OrdersController.cs").write_text(
        (repo / "OrdersController.cs").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cold_cache = tmp_path / "cache_cold"
    run_index(cold, offline=True, cache_dir=cold_cache)
    with IndexStore(next(cold_cache.rglob("*.db"))) as store:
        cold_routes = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    assert incremental == cold_routes == {("GET", "/api/v1.0/Orders")}


def test_removing_options_tokens_refreshes_inherited_versioned_controller(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_csproj(repo)
    (repo / "ApiVersioningRegistration.cs").write_text(
        "namespace App.Options;\n\n"
        "public static class ApiVersioningRegistration\n"
        "{\n"
        "    public static void Configure(dynamic options)\n"
        "    {\n"
        "        options.SubstituteApiVersionInUrl = true;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "ApiControllerBase.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Base;\n\n"
        "[ApiController]\n"
        "[ApiVersion(1.0)]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public abstract class ApiControllerBase : ControllerBase\n"
        "{\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using App.Base;\n\n"
        "namespace App.Controllers;\n\n"
        "public class OrdersController : ApiControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache_inc"
    run_index(repo, offline=True, cache_dir=cache_dir)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path) as store:
        initial = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    assert initial == {("GET", "/api/v1/Orders")}

    (repo / "ApiVersioningRegistration.cs").write_text(
        "namespace App.Options;\n\n"
        "public static class ApiVersioningRegistration\n"
        "{\n"
        "    public static void Configure(dynamic options)\n"
        "    {\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, cache_dir=cache_dir)
    with IndexStore(db_path) as store:
        incremental = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }

    cold = tmp_path / "cold"
    cold.mkdir()
    _write_csproj(cold)
    for fname in ("ApiVersioningRegistration.cs", "ApiControllerBase.cs", "OrdersController.cs"):
        (cold / fname).write_text((repo / fname).read_text(encoding="utf-8"), encoding="utf-8")
    cold_cache = tmp_path / "cache_cold"
    run_index(cold, offline=True, cache_dir=cold_cache)
    with IndexStore(next(cold_cache.rglob("*.db"))) as store:
        cold_routes = {
            (r["method"], r["route_or_trigger"])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    assert incremental == cold_routes == {("GET", "/api/v1.0/Orders")}
