# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for C# ASP.NET Core API-versioned controller route resolution."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.plugins.csharp_plugin import CSharpPlugin


def _write_web_csproj(root: Path) -> None:
    (root / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )


def test_csharp_api_version_controller_level_and_tokens(tmp_path: Path) -> None:
    _write_web_csproj(tmp_path)
    (tmp_path / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[ApiVersion("1")]\n'
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class OrdersController : ControllerBase\n"
        "{\n"
        '    [HttpGet("[action]")]\n'
        "    public IActionResult List() => Ok();\n"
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
    assert ("GET", "/api/v1/Orders/List") in http_routes


def test_csharp_api_version_multiple_versions_and_braced_version_variant(tmp_path: Path) -> None:
    _write_web_csproj(tmp_path)
    (tmp_path / "ProductsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[ApiVersion("1.0")]\n'
        "[ApiVersion(2.0)]\n"
        "[ApiVersion(3, 0)]\n"
        '[Route("api/v{version}/[controller]")]\n'
        "public class ProductsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult GetAll() => Ok();\n"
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
    assert ("GET", "/api/v1.0/Products") in http_routes
    assert ("GET", "/api/v2.0/Products") in http_routes
    assert ("GET", "/api/v3.0/Products") in http_routes
    assert not any("{version}" in route for _, route in http_routes)


def test_csharp_api_version_map_to_api_version_on_action(tmp_path: Path) -> None:
    _write_web_csproj(tmp_path)
    (tmp_path / "InvoicesController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[ApiVersion("1.0")]\n'
        '[ApiVersion("2.0")]\n'
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class InvoicesController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        '    [MapToApiVersion("2.0")]\n'
        "    public IActionResult GetV2Only() => Ok();\n\n"
        '    [HttpPost("{id}")]\n'
        '    [MapToApiVersion("1.0")]\n'
        "    [MapToApiVersion(2.0)]\n"
        "    public IActionResult UpdateBoth(int id) => Ok();\n"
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
    assert ("GET", "/api/v2.0/Invoices") in http_routes
    assert ("GET", "/api/v1.0/Invoices") not in http_routes
    assert ("POST", "/api/v1.0/Invoices/{id}") in http_routes
    assert ("POST", "/api/v2.0/Invoices/{id}") in http_routes


def test_csharp_api_version_no_version_attribute_honest_unknown_and_diagnostic(
    tmp_path: Path,
) -> None:
    _write_web_csproj(tmp_path)
    (tmp_path / "UnversionedController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class ItemsController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult GetAll() => Ok();\n"
        "}\n\n"
        "[ApiController]\n"
        '[Route("api/v{version}/[controller]")]\n'
        "public class LegacyController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult GetLegacy() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    by_route = {ep["route_or_trigger"]: ep for ep in result.entrypoints if ep["kind"] == "http"}
    assert "/api/v{version:apiVersion}/Items" in by_route
    assert "/api/v{version}/Legacy" in by_route
    assert by_route["/api/v{version:apiVersion}/Items"].get("confidence") == "heuristic"
    assert by_route["/api/v{version}/Legacy"].get("confidence") == "heuristic"

    cache_dir = tmp_path / ".cache"
    rc = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)
    db_path = next(cache_dir.rglob("*.db"))
    store = IndexStore(db_path)
    try:
        graph = build_graph(store, tmp_path)
    finally:
        store.close()
    diags = graph.get("coverage_diagnostics") or []
    assert any(
        d.get("framework") == "aspnet-core" and d.get("reason") == "low_route_coverage"
        for d in diags
    ), f"Expected aspnet-core low_route_coverage diagnostic, got {json.dumps(diags)}"


def test_csharp_api_version_preserves_bare_version_route_param(tmp_path: Path) -> None:
    _write_web_csproj(tmp_path)
    (tmp_path / "PackagesController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        "[ApiController]\n"
        '[ApiVersion("1.0")]\n'
        '[Route("api/[controller]")]\n'
        "public class PackagesController : ControllerBase\n"
        "{\n"
        '    [HttpGet("{name}/{version}")]\n'
        "    public IActionResult GetPackage(string name, string version) => Ok();\n"
        "}\n\n"
        "[ApiController]\n"
        '[ApiVersion("1.0")]\n'
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public class DocumentsController : ControllerBase\n"
        "{\n"
        '    [HttpGet("{id}/revisions/{version}")]\n'
        "    public IActionResult GetRevision(int id, string version) => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    by_route = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in result.entrypoints
        if ep["kind"] == "http"
    }
    assert ("GET", "/api/Packages/{name}/{version}") in by_route
    assert by_route[("GET", "/api/Packages/{name}/{version}")].get("confidence") == "exact"
    assert ("GET", "/api/Packages/{name}/1.0") not in by_route

    assert ("GET", "/api/v1.0/Documents/{id}/revisions/{version}") in by_route
    assert ("GET", "/api/v1.0/Documents/{id}/revisions/1.0") not in by_route


def test_csharp_api_version_class_neutral_is_exact(tmp_path: Path) -> None:
    _write_web_csproj(tmp_path)
    (tmp_path / "HealthController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Asp.Versioning;\n\n"
        "namespace App.Controllers;\n\n"
        '[Route("api/v{version:apiVersion}/[controller]")]\n'
        "public abstract class BaseController : ControllerBase\n"
        "{\n"
        "}\n\n"
        "[ApiController]\n"
        "[ApiVersionNeutral]\n"
        "public class HealthController : BaseController\n"
        "{\n"
        "    [HttpGet]\n"
        "    public IActionResult Check() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    by_route = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in result.entrypoints
        if ep["kind"] == "http"
    }
    assert ("GET", "/api/v{version:apiVersion}/Health") in by_route
    assert by_route[("GET", "/api/v{version:apiVersion}/Health")].get("confidence") == "exact"

    cache_dir = tmp_path / ".cache"
    rc = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)
    db_path = next(cache_dir.rglob("*.db"))
    store = IndexStore(db_path)
    try:
        graph = build_graph(store, tmp_path)
    finally:
        store.close()
    diags = graph.get("coverage_diagnostics") or []
    assert not any(
        d.get("framework") == "aspnet-core" and d.get("reason") == "low_route_coverage"
        for d in diags
    ), f"Unexpected aspnet-core low_route_coverage diagnostic: {json.dumps(diags)}"
