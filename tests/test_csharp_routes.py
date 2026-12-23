# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index

_CSPROJ = (
    '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>'
    "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n"
)


def _index_http_routes(repo: Path, tmp_path: Path, files: dict[str, str]) -> set[tuple[str, str]]:
    repo.mkdir()
    (repo / "App.csproj").write_text(_CSPROJ, encoding="utf-8")
    for rel, content in files.items():
        (repo / rel).write_text(content, encoding="utf-8")
    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, offline=True)
    db_path = next(cache_dir.rglob("index.db"))
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'http'"
        ).fetchall()
    return {(str(m), str(r)) for m, r in rows}


def test_application_model_convention_route_prefix(tmp_path: Path) -> None:
    routes = _index_http_routes(
        tmp_path / "mvc_repo",
        tmp_path,
        {
            "Conventions.cs": (
                "using Microsoft.AspNetCore.Mvc;\n"
                "using Microsoft.AspNetCore.Mvc.ApplicationModels;\n"
                "namespace App.Infrastructure;\n"
                "public class GroupByApiRootConvention : IApplicationModelConvention {\n"
                "    public void Apply(ApplicationModel app) {\n"
                '        foreach (var c in app.Controllers) c.ApiExplorer.GroupName = "v1";\n'
                "    }\n"
                "}\n"
                "public class ApiRoutePrefixConvention(string prefix)\n"
                "    : IApplicationModelConvention {\n"
                "    private readonly AttributeRouteModel _p = new(new RouteAttribute(prefix));\n"
                "    public void Apply(ApplicationModel app) {\n"
                "        foreach (var c in app.Controllers) foreach (var s in c.Selectors)\n"
                "            s.AttributeRouteModel = s.AttributeRouteModel == null ? _p\n"
                "                : AttributeRouteModel.CombineAttributeRouteModel(\n"
                "                    _p, s.AttributeRouteModel);\n"
                "    }\n"
                "}\n"
            ),
            "Program.cs": (
                "using App.Infrastructure;\n"
                "var builder = WebApplication.CreateBuilder(args);\n"
                "builder.Services.AddControllers(opt => {\n"
                "    opt.Conventions.Add(new GroupByApiRootConvention());\n"
                "    opt.Conventions.Add(new ApiRoutePrefixConvention(\n"
                '        builder.Configuration["ApiPrefix"] ?? "api"));\n'
                "});\n"
            ),
            "ArticlesController.cs": (
                "using Microsoft.AspNetCore.Mvc;\n"
                "namespace App.Controllers;\n"
                '[Route("articles")]\n'
                "public class ArticlesController : ControllerBase {\n"
                "    [HttpGet] public IActionResult List() => Ok();\n"
                '    [HttpGet("{slug}")] public IActionResult Get(string slug) => Ok();\n'
                '    [HttpGet("/healthz")] public IActionResult Health() => Ok();\n'
                "}\n"
            ),
        },
    )
    assert ("GET", "/api/articles") in routes
    assert ("GET", "/api/articles/{slug}") in routes
    assert ("GET", "/healthz") in routes
    assert ("GET", "/articles") not in routes


def test_map_group_class_name_endpoint_group_convention(tmp_path: Path) -> None:
    routes = _index_http_routes(
        tmp_path / "clean_repo",
        tmp_path,
        {
            "IEndpointGroup.cs": (
                "namespace Web.Infrastructure;\n"
                "public interface IEndpointGroup {\n"
                "    static virtual string? RoutePrefix => null;\n"
                "    static abstract void Map(RouteGroupBuilder groupBuilder);\n"
                "}\n"
            ),
            "WebApplicationExtensions.cs": (
                "using System.Reflection;\n"
                "namespace Web.Infrastructure;\n"
                "public static class WebApplicationExtensions {\n"
                "    public static WebApplication MapEndpoints(\n"
                "        this WebApplication app, Assembly assembly) {\n"
                "        foreach (var type in assembly.GetExportedTypes()) {\n"
                "            if (!type.IsAssignableTo(typeof(IEndpointGroup))) continue;\n"
                "            var groupName = type.Name;\n"
                "            var routePrefix = type.GetProperty(\n"
                "                nameof(IEndpointGroup.RoutePrefix))?.GetValue(null)\n"
                '                as string ?? $"/api/{groupName}";\n'
                "            var group = app.MapGroup(routePrefix);\n"
                "            type.GetMethod(nameof(IEndpointGroup.Map))!.Invoke(null, [group]);\n"
                "        }\n"
                "        return app;\n"
                "    }\n"
                "}\n"
            ),
            "TodoItems.cs": (
                "using Web.Infrastructure;\n"
                "namespace Web.Endpoints;\n"
                "public class TodoItems : IEndpointGroup {\n"
                "    public static void Map(RouteGroupBuilder groupBuilder) {\n"
                "        groupBuilder.RequireAuthorization();\n"
                "        groupBuilder.MapPost(CreateTodoItem);\n"
                '        groupBuilder.MapPut(UpdateTodoItem, "{id}");\n'
                "    }\n"
                "    public static void CreateTodoItem() {}\n"
                "    public static void UpdateTodoItem(int id) {}\n"
                "}\n"
            ),
            "CustomGroup.cs": (
                "using Web.Infrastructure;\n"
                "namespace Web.Endpoints;\n"
                "public class CustomGroup : IEndpointGroup {\n"
                '    public static string? RoutePrefix => "/api/v2/custom";\n'
                "    public static void Map(RouteGroupBuilder groupBuilder) {\n"
                '        groupBuilder.MapGet(GetCustom, "list");\n'
                "    }\n"
                "    public static void GetCustom() {}\n"
                "}\n"
            ),
        },
    )
    assert ("POST", "/api/TodoItems") in routes
    assert ("PUT", "/api/TodoItems/{id}") in routes
    assert ("GET", "/api/v2/custom/list") in routes
    assert ("POST", "/") not in routes
