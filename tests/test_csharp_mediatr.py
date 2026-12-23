"""Tests for C# MediatR / Mediator Send and Publish handler dispatch."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.csharp_plugin import CSharpPlugin
from arch_indexer.reach import query_reach


def _index_cs(tmp_path: Path, files: dict[str, str]):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    unit = IndexUnit(
        unit_id="cs-unit",
        name="cs-unit",
        language="csharp",
        root_dir=tmp_path,
        files=[tmp_path / rel for rel in files],
    )
    return CSharpPlugin().index_unit_tier2(unit)


def test_isender_send_param_and_new_expr_resolve_to_handler(tmp_path: Path) -> None:
    res = _index_cs(
        tmp_path,
        {
            "App/Requests.cs": """using MediatR;
namespace App.Todo;
public record CreateTodoCommand(string Title) : IRequest<int>;
public record GetTodosQuery : IRequest<string>;
public class CreateTodoCommandHandler : IRequestHandler<CreateTodoCommand, int> {
  public Task<int> Handle(CreateTodoCommand r, CancellationToken ct) => Task.FromResult(1);
}
public class GetTodosQueryHandler : IRequestHandler<GetTodosQuery, string> {
  public Task<string> Handle(GetTodosQuery r, CancellationToken ct) => Task.FromResult("");
}""",
            "App/Endpoints.cs": """using MediatR;
namespace App.Todo;
public class TodoEndpoints {
  public static Task<int> Create(ISender s, CreateTodoCommand cmd) => s.Send(cmd);
  public static Task<string> List(ISender s) => s.Send(new GetTodosQuery());
}""",
        },
    )
    calls = {(r["enclosing_fqname"], r["symbol_fqname"]) for r in res.references}
    assert ("App.Todo.TodoEndpoints.Create", "App.Todo.CreateTodoCommandHandler.Handle") in calls
    assert ("App.Todo.TodoEndpoints.List", "App.Todo.GetTodosQueryHandler.Handle") in calls


def test_imediator_nested_command_and_handler_dispatch(tmp_path: Path) -> None:
    res = _index_cs(
        tmp_path,
        {
            "Features/Users/Create.cs": """using Mediator;
namespace Conduit.Features.Users;
public class Create {
  public record Command(string Email) : IRequest<string>;
  public class Handler : IRequestHandler<Command, string> {
    public ValueTask<string> Handle(Command m, CancellationToken ct) => new("ok");
  }
}""",
            "Features/Users/UsersController.cs": """using Mediator;
namespace Conduit.Features.Users;
public class UsersController(IMediator mediator) {
  public ValueTask<string> Register(Create.Command cmd, CancellationToken ct)
    => mediator.Send(cmd, ct);
}""",
        },
    )
    calls = {(r["enclosing_fqname"], r["symbol_fqname"]) for r in res.references}
    assert (
        "Conduit.Features.Users.UsersController.Register",
        "Conduit.Features.Users.Create.Handler.Handle",
    ) in calls


def test_ipublisher_publish_dispatches_to_all_notification_handlers(tmp_path: Path) -> None:
    res = _index_cs(
        tmp_path,
        {
            "Events/OrderPlaced.cs": """using MediatR;
namespace Shop.Events;
public record OrderPlaced(int OrderId) : INotification;
public class SendEmailHandler : INotificationHandler<OrderPlaced> {
  public Task Handle(OrderPlaced n, CancellationToken ct) => Task.CompletedTask;
}
public class UpdateInventoryHandler : INotificationHandler<OrderPlaced> {
  public Task Handle(OrderPlaced n, CancellationToken ct) => Task.CompletedTask;
}
public class CheckoutService(IPublisher publisher) {
  public Task Complete(int id) => publisher.Publish(new OrderPlaced(id));
}""",
        },
    )
    calls = {(r["enclosing_fqname"], r["symbol_fqname"]) for r in res.references}
    assert ("Shop.Events.CheckoutService.Complete", "Shop.Events.SendEmailHandler.Handle") in calls
    assert (
        "Shop.Events.CheckoutService.Complete",
        "Shop.Events.UpdateInventoryHandler.Handle",
    ) in calls


def test_non_mediatr_send_does_not_dispatch_to_mediatr_handler(tmp_path: Path) -> None:
    res = _index_cs(
        tmp_path,
        {
            "Mail/Mailer.cs": """using MediatR;
namespace Mail;
public record PingCommand : IRequest;
public class PingHandler : IRequestHandler<PingCommand> {
  public Task Handle(PingCommand r, CancellationToken ct) => Task.CompletedTask;
}
public class EmailClient { public void Send(PingCommand msg) {} }
public class Notifier(EmailClient client) {
  public void Notify(PingCommand msg) => client.Send(msg);
}""",
        },
    )
    calls = {(r["enclosing_fqname"], r["symbol_fqname"]) for r in res.references}
    assert ("Mail.Notifier.Notify", "Mail.EmailClient.Send") in calls
    assert ("Mail.Notifier.Notify", "Mail.PingHandler.Handle") not in calls


def test_cross_csproj_mediatr_reach(tmp_path: Path) -> None:
    files = {
        "MyApp.sln": "",
        "src/Application/Application.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>',
        "src/Application/CreateItem.cs": """using MediatR;
namespace MyApp.Application;
public record CreateItemCommand(string Name) : IRequest<int>;
public class CreateItemCommandHandler : IRequestHandler<CreateItemCommand, int> {
  public Task<int> Handle(CreateItemCommand r, CancellationToken ct) => Task.FromResult(42);
}""",
        "src/Web/Web.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
        "src/Web/ItemsController.cs": """using MediatR;
using Microsoft.AspNetCore.Mvc;
using MyApp.Application;
namespace MyApp.Web;
[ApiController, Route("api/items")]
public class ItemsController(ISender sender) : ControllerBase {
  [HttpPost] public Task<int> Create(CreateItemCommand cmd) => sender.Send(cmd);
}""",
    }
    repo = tmp_path / "repo"
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    cache_dir = tmp_path / "cache"
    run_index(repo, cache_dir=cache_dir, offline=True)
    db_path = next(cache_dir.rglob("index.db"))
    with sqlite3.connect(db_path) as conn:
        result = query_reach(conn, "MyApp.Application.CreateItemCommandHandler.Handle")
    chains = result.get("chains", [])
    assert chains, f"Expected reach chain from /api/items, got: {result}"
    assert any(c["entrypoint"].get("route_or_trigger") == "/api/items" for c in chains)


def test_resolve_type_in_scope_ignores_constructors_and_methods(tmp_path: Path) -> None:
    res = _index_cs(
        tmp_path,
        {
            "Shop/Order.cs": """namespace Shop;
public class Order {
  public Order() {}
  public void Validate() {}
  public void Copy(Order other) {
    other.Validate();
  }
}""",
            "App/Users.cs": """using MediatR;
namespace App;
public record CreateUser(string Name) : IRequest<int>;
public class CreateUserHandler : IRequestHandler<CreateUser, int> {
  public Task<int> Handle(CreateUser r, CancellationToken ct) => Task.FromResult(1);
}
public class UsersController(ISender sender) {
  public Task<int> CreateUser(CreateUser cmd) => sender.Send(cmd);
}""",
        },
    )
    calls = {(r["enclosing_fqname"], r["symbol_fqname"]) for r in res.references}
    assert ("Shop.Order.Copy", "Shop.Order.Validate") in calls
    assert ("App.UsersController.CreateUser", "App.CreateUserHandler.Handle") in calls


def test_global_stmts_minimal_api_dispatches_to_mediatr_handler(tmp_path: Path) -> None:
    res = _index_cs(
        tmp_path,
        {
            "Todo.cs": """using MediatR;
namespace App.Todo;
public record CreateTodoCommand(string Title) : IRequest<int>;
public class CreateTodoCommandHandler : IRequestHandler<CreateTodoCommand, int> {
  public Task<int> Handle(CreateTodoCommand r, CancellationToken ct) => Task.FromResult(1);
}""",
            "Program.cs": """using MediatR;
using App.Todo;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapPost("/todos", (ISender s, CreateTodoCommand cmd) => s.Send(cmd));
app.Run();""",
        },
    )
    calls = {r["symbol_fqname"] for r in res.references}
    assert "App.Todo.CreateTodoCommandHandler.Handle" in calls
