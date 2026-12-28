# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

from pathlib import Path

from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory

_WEB_CSPROJ = (
    '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>'
    "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n"
)

_LIB_CSPROJ = (
    '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
    "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n"
)


def _index_statuses(repo: Path, tmp_path: Path) -> dict[tuple[str, str], str]:
    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        graph = build_graph(store, repo)
        inv = build_inventory(store.conn, graph)
    finally:
        store.close()
    return {
        (item["method"], item["route_or_trigger"]): item["login_status"] for item in inv["items"]
    }


def test_custom_auth_attribute_and_in_method_forbid_not_public(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    (repo / "Web").mkdir(parents=True)
    (repo / "AuthLib").mkdir(parents=True)
    (repo / "AuthLib" / "AuthLib.csproj").write_text(_LIB_CSPROJ, encoding="utf-8")
    (repo / "AuthLib" / "SubprocessAuthAttribute.cs").write_text(
        "using Microsoft.AspNetCore.Mvc.Filters;\n"
        "namespace AuthLib;\n"
        "public class SubprocessAuthAttribute : ActionFilterAttribute {}\n",
        encoding="utf-8",
    )
    (repo / "Web" / "Web.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo / "Web" / "Program.cs").write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo / "Web" / "TasksController.cs").write_text(
        "using AuthLib;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace Web.Controllers;\n"
        "[ApiController]\n"
        '[Route("api/tasks")]\n'
        "public class TasksController : ControllerBase {\n"
        '    [HttpPut("{id}")]\n'
        "    [SubprocessAuth]\n"
        "    public IActionResult Update(string id) {\n"
        "        if (id == null) return Forbid();\n"
        "        return Ok();\n"
        "    }\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    statuses = _index_statuses(repo, tmp_path)
    assert statuses[("PUT", "/api/tasks/{id}")] == "not_determined"
    assert statuses[("GET", "/api/tasks")] == "public"


def test_unreadable_base_class_and_missing_startup_not_public(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    (repo / "Web").mkdir(parents=True)
    (repo / "BaseLib").mkdir(parents=True)
    (repo / "BaseLib" / "BaseLib.csproj").write_text(_LIB_CSPROJ, encoding="utf-8")
    (repo / "BaseLib" / "ProtectedBaseController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace BaseLib;\n"
        "[Authorize]\n"
        "public abstract class ProtectedBaseController : ControllerBase {}\n",
        encoding="utf-8",
    )
    (repo / "Web" / "Web.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo / "Web" / "Program.cs").write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo / "Web" / "ItemsController.cs").write_text(
        "using BaseLib;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace Web.Controllers;\n"
        '[Route("api/items")]\n'
        "public class ItemsController : ProtectedBaseController {\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    statuses = _index_statuses(repo, tmp_path)
    assert statuses[("GET", "/api/items")] == "not_determined"


def test_unit_without_startup_not_public(tmp_path: Path) -> None:
    repo = tmp_path / "lib_only"
    repo.mkdir()
    (repo / "ApiLib.csproj").write_text(_LIB_CSPROJ, encoding="utf-8")
    (repo / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace ApiLib;\n"
        "[ApiController]\n"
        '[Route("api/orders")]\n'
        "public class OrdersController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    statuses = _index_statuses(repo, tmp_path)
    assert statuses[("GET", "/api/orders")] == "not_determined"


def test_map_controllers_require_authorization_and_authorize_filter(tmp_path: Path) -> None:
    repo = tmp_path / "mapped"
    repo.mkdir()
    (repo / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.MapControllers().RequireAuthorization();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo / "UsersController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("users")]\n'
        "public class UsersController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        '    [HttpGet("ping")]\n'
        "    [AllowAnonymous]\n"
        "    public IActionResult Ping() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    statuses = _index_statuses(repo, tmp_path)
    assert statuses[("GET", "/users")] == "protected"
    assert statuses[("GET", "/users/ping")] == "public"


def test_global_authorize_filter_and_unreadable_convention(tmp_path: Path) -> None:
    repo1 = tmp_path / "global_filter"
    repo1.mkdir()
    (repo1 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo1 / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Mvc.Authorization;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers(opt => {\n"
        "    opt.Filters.Add(new AuthorizeFilter());\n"
        "});\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo1 / "NotesController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("notes")]\n'
        "public class NotesController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        '    [HttpGet("public")]\n'
        "    [AllowAnonymous]\n"
        "    public IActionResult Public() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s1 = _index_statuses(repo1, tmp_path / "c1")
    assert s1[("GET", "/notes")] == "protected"
    assert s1[("GET", "/notes/public")] == "public"

    repo2 = tmp_path / "ext_conv"
    repo2.mkdir()
    (repo2 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo2 / "Program.cs").write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers(opt => {\n"
        "    opt.Conventions.Add(new ExternalAuthConvention());\n"
        "});\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo2 / "NotesController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("notes")]\n'
        "public class NotesController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s2 = _index_statuses(repo2, tmp_path / "c2")
    assert s2[("GET", "/notes")] == "not_determined"


def test_refusing_middleware_and_safe_middleware(tmp_path: Path) -> None:
    repo1 = tmp_path / "refusing_mw"
    repo1.mkdir()
    (repo1 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo1 / "ApiKeyMiddleware.cs").write_text(
        "using Microsoft.AspNetCore.Http;\n"
        "namespace App;\n"
        "public class ApiKeyMiddleware(RequestDelegate next) {\n"
        "    public async Task InvokeAsync(HttpContext ctx) {\n"
        '        if (!ctx.Request.Headers.ContainsKey("X-Api-Key")) {\n'
        "            ctx.Response.StatusCode = 401;\n"
        "            return;\n"
        "        }\n"
        "        await next(ctx);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo1 / "Program.cs").write_text(
        "using App;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.UseMiddleware<ApiKeyMiddleware>();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo1 / "DataController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("data")]\n'
        "public class DataController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s1 = _index_statuses(repo1, tmp_path / "c1")
    assert s1[("GET", "/data")] == "not_determined"

    repo2 = tmp_path / "safe_mw"
    repo2.mkdir()
    (repo2 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo2 / "TimingMiddleware.cs").write_text(
        "using Microsoft.AspNetCore.Http;\n"
        "namespace App;\n"
        "public class TimingMiddleware(RequestDelegate next) {\n"
        "    public async Task InvokeAsync(HttpContext ctx) {\n"
        "        await next(ctx);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo2 / "Program.cs").write_text(
        "using App;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.UseMiddleware<TimingMiddleware>();\n"
        "app.Use(async (ctx, next) => { await next(); });\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo2 / "HealthController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("health")]\n'
        "public class HealthController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s2 = _index_statuses(repo2, tmp_path / "c2")
    assert s2[("GET", "/health")] == "public"


def test_auth_builder_fluent_chain_and_helper_lambda_not_public(tmp_path: Path) -> None:
    repo1 = tmp_path / "builder_default"
    repo1.mkdir()
    (repo1 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo1 / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddAuthorizationBuilder()\n"
        "    .SetDefaultPolicy(new AuthorizationPolicyBuilder()\n"
        "        .RequireAuthenticatedUser().Build());\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo1 / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("orders")]\n'
        "public class OrdersController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        '    [HttpGet("open")]\n'
        "    [AllowAnonymous]\n"
        "    public IActionResult Open() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s1 = _index_statuses(repo1, tmp_path / "c1")
    assert s1[("GET", "/orders")] == "not_determined"
    assert s1[("GET", "/orders/open")] == "public"

    repo2 = tmp_path / "helper_lambda"
    repo2.mkdir()
    (repo2 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo2 / "Program.cs").write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddAuthorization(opt => ConfigureAuth(opt));\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n"
        "static void ConfigureAuth(object opt) {}\n",
        encoding="utf-8",
    )
    (repo2 / "OrdersController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("orders")]\n'
        "public class OrdersController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s2 = _index_statuses(repo2, tmp_path / "c2")
    assert s2[("GET", "/orders")] == "not_determined"


def test_refusal_result_constructors_and_status_code_calls_not_public(tmp_path: Path) -> None:
    repo = tmp_path / "refusal_results"
    repo.mkdir()
    (repo / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo / "ApiKeyActionFilter.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "using Microsoft.AspNetCore.Mvc.Filters;\n"
        "namespace App;\n"
        "public class ApiKeyActionFilter : IActionFilter {\n"
        "    public void OnActionExecuting(ActionExecutingContext ctx) {\n"
        "        ctx.Result = new UnauthorizedResult();\n"
        "    }\n"
        "    public void OnActionExecuted(ActionExecutedContext ctx) {}\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Program.cs").write_text(
        "using App;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers(opt => opt.Filters.Add<ApiKeyActionFilter>());\n"
        "var app = builder.Build();\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo / "ItemsController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("items")]\n'
        "public class ItemsController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        '    [HttpGet("forbid")]\n'
        "    public IActionResult ForbidItem() => new ForbidResult();\n"
        '    [HttpGet("sc403")]\n'
        "    public IActionResult Denied() => StatusCode(403);\n"
        "}\n",
        encoding="utf-8",
    )
    s = _index_statuses(repo, tmp_path / "c1")
    assert s[("GET", "/items")] == "not_determined"
    assert s[("GET", "/items/forbid")] == "not_determined"
    assert s[("GET", "/items/sc403")] == "not_determined"

    repo2 = tmp_path / "min_results"
    repo2.mkdir()
    (repo2 / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo2 / "Program.cs").write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        'app.MapGet("/min-401", () => Results.StatusCode(401));\n'
        'app.MapGet("/min-ok", () => Results.Ok());\n'
        "app.Run();\n",
        encoding="utf-8",
    )
    s2 = _index_statuses(repo2, tmp_path / "c2")
    assert s2[("GET", "/min-401")] == "not_determined"
    assert s2[("GET", "/min-ok")] == "public"


def test_partial_reindex_widens_on_middleware_and_filter_files(tmp_path: Path) -> None:
    from arch_indexer.plugins.csharp_plugin import CSharpPlugin

    repo = tmp_path / "widening"
    repo.mkdir()
    (repo / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    mw = repo / "TimingMiddleware.cs"
    mw.write_text(
        "using Microsoft.AspNetCore.Http;\n"
        "namespace App.Middleware;\n"
        "public class TimingMiddleware(RequestDelegate next) {\n"
        "    public async Task InvokeAsync(HttpContext ctx) => await next(ctx);\n"
        "}\n",
        encoding="utf-8",
    )
    flt = repo / "CustomFilter.cs"
    flt.write_text(
        "using Microsoft.AspNetCore.Mvc.Filters;\n"
        "namespace App.Filters;\n"
        "public class CustomFilter : ActionFilterAttribute {}\n",
        encoding="utf-8",
    )
    ctrl = repo / "PublicController.cs"
    ctrl.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("pub")]\n'
        "public class PublicController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    plugin = CSharpPlugin()
    path_by_rel = {
        "App.csproj": repo / "App.csproj",
        "TimingMiddleware.cs": mw,
        "CustomFilter.cs": flt,
        "PublicController.cs": ctrl,
    }
    assert "PublicController.cs" in plugin.partial_reindex_paths(
        path_by_rel, ["TimingMiddleware.cs"]
    )
    assert "PublicController.cs" in plugin.partial_reindex_paths(path_by_rel, ["CustomFilter.cs"])


def test_domain_use_calls_do_not_invalidate_public_routes(tmp_path: Path) -> None:
    repo = tmp_path / "domain_use"
    repo.mkdir()
    (repo / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
    (repo / "DomainService.cs").write_text(
        "namespace App.Domain;\n"
        "public class DomainService {\n"
        "    public void Run(dynamic item, dynamic client,\n"
        "        System.Collections.Generic.List<int> xs) {\n"
        "        item.Use();\n"
        "        client.Use(item);\n"
        "        xs.ForEach(x => item.Use(x));\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Program.cs").write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddControllers();\n"
        "var app = builder.Build();\n"
        "app.Use(async (ctx, next) => { await next(); });\n"
        "app.MapControllers();\n"
        "app.Run();\n",
        encoding="utf-8",
    )
    (repo / "HealthController.cs").write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("health")]\n'
        "public class HealthController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult Get() => Ok();\n"
        "}\n",
        encoding="utf-8",
    )
    s = _index_statuses(repo, tmp_path / "c1")
    assert s[("GET", "/health")] == "public"


def test_inline_use_refusal_lambdas_and_mvc_options_helpers_not_public(tmp_path: Path) -> None:
    ctrl = (
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("items")]\n'
        "public class ItemsController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public IActionResult List() => Ok();\n"
        "}\n"
    )
    cases = [
        (
            "use_two_param",
            "var builder = WebApplication.CreateBuilder(args);\n"
            "builder.Services.AddControllers();\n"
            "var app = builder.Build();\n"
            "app.Use(async (ctx, next) => { ctx.Response.StatusCode = 401; return; });\n"
            "app.MapControllers();\n"
            "app.Run();\n",
        ),
        (
            "use_one_param",
            "var builder = WebApplication.CreateBuilder(args);\n"
            "builder.Services.AddControllers();\n"
            "var app = builder.Build();\n"
            "app.Use(next => async ctx => { ctx.Response.StatusCode = 401; return; });\n"
            "app.MapControllers();\n"
            "app.Run();\n",
        ),
        (
            "mvc_helper_direct",
            "var builder = WebApplication.CreateBuilder(args);\n"
            "builder.Services.AddControllers(opt => ConfigureMvc(opt));\n"
            "var app = builder.Build();\n"
            "app.MapControllers();\n"
            "app.Run();\n"
            "static void ConfigureMvc(object opt) {}\n",
        ),
        (
            "mvc_helper_member",
            "var builder = WebApplication.CreateBuilder(args);\n"
            "builder.Services.AddControllers(opt => MvcSetup.Configure(opt));\n"
            "var app = builder.Build();\n"
            "app.MapControllers();\n"
            "app.Run();\n"
            "static class MvcSetup { public static void Configure(object opt) {} }\n",
        ),
    ]
    for name, program_cs in cases:
        repo = tmp_path / name
        repo.mkdir()
        (repo / "App.csproj").write_text(_WEB_CSPROJ, encoding="utf-8")
        (repo / "Program.cs").write_text(program_cs, encoding="utf-8")
        (repo / "ItemsController.cs").write_text(ctrl, encoding="utf-8")
        s = _index_statuses(repo, tmp_path / f"cache_{name}")
        assert s[("GET", "/items")] == "not_determined", name
