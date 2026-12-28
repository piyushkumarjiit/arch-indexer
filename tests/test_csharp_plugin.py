# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import json
from pathlib import Path

import tree_sitter_c_sharp as tscsharp
from tree_sitter import Language, Parser

from arch_indexer.core.toolchain import detect_languages
from arch_indexer.indexer import run_index
from arch_indexer.plugins.csharp_plugin import CSharpPlugin, _parse_csproj


def test_csharp_abi14_parser_smoke() -> None:
    lang = Language(tscsharp.language())
    assert lang.version == 14
    parser = Parser(lang)
    tree = parser.parse(b"namespace Demo; public record Item(int Id);")
    assert not tree.root_node.has_error
    assert [c.type for c in tree.root_node.named_children] == [
        "file_scoped_namespace_declaration",
        "record_declaration",
    ]


def test_csharp_multi_csproj_indexing(tmp_path: Path) -> None:
    (tmp_path / "App.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 12.00\n"
        'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = '
        '"Domain", "src\\Domain\\Domain.csproj", "{11111111-1111-1111-1111-111111111111}"\n'
        "EndProject\n"
        'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = '
        '"Api", "src\\Api\\Api.csproj", "{22222222-2222-2222-2222-222222222222}"\n'
        "EndProject\n",
        encoding="utf-8",
    )

    domain_dir = tmp_path / "src" / "Domain"
    domain_dir.mkdir(parents=True)
    (domain_dir / "Domain.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "  <ItemGroup>\n"
        '    <PackageReference Include="Dapper" Version="2.1.35" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (domain_dir / "Models.cs").write_text(
        "using System;\n\n"
        "namespace Domain.Models\n"
        "{\n"
        "    public record User(int Id, string Name);\n\n"
        "    public interface IUserRepository\n"
        "    {\n"
        "        User FindById(int id);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    api_dir = tmp_path / "src" / "Api"
    api_dir.mkdir(parents=True)
    (api_dir / "Api.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "  <ItemGroup>\n"
        '    <ProjectReference Include="..\\Domain\\Domain.csproj" />\n'
        '    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (api_dir / "UserService.cs").write_text(
        "using System;\n"
        "using Domain.Models;\n\n"
        "namespace Api.Services;\n\n"
        "public class UserService : IUserRepository\n"
        "{\n"
        "    public UserService() {}\n"
        '    public User FindById(int id) => new User(id, "a");\n'
        "}\n",
        encoding="utf-8",
    )

    assert "csharp" in detect_languages(tmp_path)

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert [u.unit_id for u in units] == ["csharp:src/Api", "csharp:src/Domain"]
    assert units[0].metadata["package_references"] == ["Microsoft.EntityFrameworkCore"]
    assert units[1].metadata["package_references"] == ["Dapper"]

    rc = run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache")
    assert rc in (0, 2)

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    mod_names = {m["name"] for m in graph["modules"]}
    assert {"Api", "Domain"}.issubset(mod_names)

    deps = json.loads(
        (tmp_path / "docs" / "arch" / "dependencies.json").read_text(encoding="utf-8")
    )
    nuget_pkgs = {p["package"] for p in deps["packages"] if p["ecosystem"] == "nuget"}
    assert {"dapper", "microsoft.entityframeworkcore"}.issubset(nuget_pkgs)

    import sqlite3

    conn = sqlite3.connect(next((tmp_path / ".cache").rglob("index.db")))
    try:
        rels = {
            (r[0], r[1], r[2])
            for r in conn.execute(
                "SELECT source_fqname, target_fqname, kind FROM symbol_relations"
            ).fetchall()
        }
        syms = {(r[0], r[1]) for r in conn.execute("SELECT fqname, kind FROM symbols").fetchall()}
    finally:
        conn.close()

    assert ("Domain.Models.User", "record") in syms
    assert ("Domain.Models.IUserRepository", "interface") in syms
    assert ("Api.Services.UserService", "class") in syms
    assert ("Api.Services.UserService.FindById", "method") in syms
    assert (
        "Api.Services.UserService",
        "Domain.Models.IUserRepository",
        "implements",
    ) in rels


def test_parse_csproj_extracts_values(tmp_path: Path) -> None:
    proj = tmp_path / "Api.csproj"
    proj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <!-- <AssemblyName>Ignored</AssemblyName> -->\n"
        "  <PropertyGroup>\n"
        "    <TargetFramework>net8.0</TargetFramework>\n"
        "    <AssemblyName>Acme.Api</AssemblyName>\n"
        "    <RootNamespace>Acme.Api.Root</RootNamespace>\n"
        "  </PropertyGroup>\n"
        "  <ItemGroup>\n"
        '    <ProjectReference Include="..\\Domain\\Domain.csproj" />\n'
        '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
        "    <PackageReference Update='Serilog' Version=\"3.0.0\"></PackageReference>\n"
        '    <PackageReference Include="Newtonsoft.Json" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    assert _parse_csproj(proj) == {
        "name": "Acme.Api",
        "root_namespace": "Acme.Api.Root",
        "implicit_usings": False,
        "using_namespaces": [],
        "package_references": ["Newtonsoft.Json", "Serilog"],
        "project_references": ["../Domain/Domain.csproj"],
    }


def test_parse_csproj_ignores_entities(tmp_path: Path) -> None:
    import time

    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET", encoding="utf-8")
    lol = '  <!ENTITY lol0 "lol">\n' + "".join(
        f'  <!ENTITY lol{i} "{f"&lol{i - 1};" * 10}">\n' for i in range(1, 10)
    )
    proj = tmp_path / "Bomb.csproj"
    proj.write_text(
        '<?xml version="1.0"?>\n'
        "<!DOCTYPE Project [\n"
        f"{lol}"
        f'  <!ENTITY xxe SYSTEM "file://{secret.as_posix()}">\n'
        "]>\n"
        "<Project>\n"
        "  <PropertyGroup>\n"
        "    <AssemblyName>&lol9;</AssemblyName>\n"
        "    <RootNamespace>&xxe;</RootNamespace>\n"
        "  </PropertyGroup>\n"
        '  <ItemGroup><PackageReference Include="&xxe;" /></ItemGroup>\n'
        "</Project>\n",
        encoding="utf-8",
    )
    start = time.monotonic()
    result = _parse_csproj(proj)
    assert time.monotonic() - start < 1.0
    assert "TOP-SECRET" not in json.dumps(result)
    assert "lollol" not in json.dumps(result)
    assert result["name"] == "&lol9;"
    assert result["root_namespace"] == "&xxe;"
    assert result["package_references"] == ["&xxe;"]


def test_parse_nuget_xml_extracts_packages_and_ignores_entities(tmp_path: Path) -> None:
    from arch_indexer.dependencies import _parse_nuget_xml

    props = tmp_path / "Directory.Packages.props"
    props.write_text(
        "<Project>\n"
        '  <!-- <PackageVersion Include="Ignored" /> -->\n'
        "  <ItemGroup>\n"
        '    <PackageVersion Include="Serilog" Version="3.1.1" />\n'
        '    <PackageReference Update="Dapper" Version="2.1.35" />\n'
        '    <PackageReference Include="$(DynamicPkg)" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    assert _parse_nuget_xml(props, "Directory.Packages.props") == [
        ("nuget", "Serilog", 4),
        ("nuget", "Dapper", 5),
    ]

    pkg_cfg = tmp_path / "packages.config"
    pkg_cfg.write_text(
        "<packages>\n"
        '  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" />\n'
        "</packages>\n",
        encoding="utf-8",
    )
    assert _parse_nuget_xml(pkg_cfg, "packages.config") == [("nuget", "Newtonsoft.Json", 2)]

    bomb = tmp_path / "Bomb.csproj"
    bomb.write_text(
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE Project [<!ENTITY xxe "TOP-SECRET">]>\n'
        '<Project><ItemGroup><PackageReference Include="&xxe;" /></ItemGroup></Project>\n',
        encoding="utf-8",
    )
    rows = _parse_nuget_xml(bomb, "Bomb.csproj")
    assert rows == [("nuget", "&xxe;", 3)]


def test_csharp_positional_record_namespace_using_and_type_resolution(tmp_path: Path) -> None:
    (tmp_path / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk" />\n', encoding="utf-8")
    (tmp_path / "Base.cs").write_text(
        "namespace Domain.Models;\n\n"
        "public record User(int Id);\n\n"
        "public class BaseService\n"
        "{\n"
        "    public BaseService() {}\n"
        "    public void ExternalMethod() {}\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "PartA.cs").write_text(
        "namespace Api.Services\n"
        "{\n"
        "    using Domain.Models;\n\n"
        "    public partial class PartialWorker : BaseService\n"
        "    {\n"
        "        public PartialWorker() {}\n"
        "    }\n\n"
        "    public record Admin(int Id) : User(Id);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "PartB.cs").write_text(
        "namespace Api.Services\n"
        "{\n"
        "    public partial class PartialWorker : PartialBase {}\n"
        "    public class PartialBase\n"
        "    {\n"
        "        public PartialBase() {}\n"
        "    }\n"
        "    public class MethodNamedBase : ExternalMethod {}\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    unit = units[0]
    defs = plugin.extract_definitions(unit)
    all_fqs = {s["fqname"] for s in defs[1]} | {"Other.Unit.CrossType", "Other.Unit.CrossType.Ctor"}
    res = plugin.index_unit_tier2(
        unit,
        symbol_context={"fqnames": {"csharp": all_fqs}},
        definitions=defs,
    )

    rels = {(r["source_fqname"], r["target_fqname"], r["kind"]) for r in res.symbol_relations}
    assert ("Api.Services.Admin", "Domain.Models.User", "extends") in rels
    assert ("Api.Services.PartialWorker", "Domain.Models.BaseService", "extends") in rels
    assert ("Api.Services.PartialWorker", "Api.Services.PartialBase", "extends") in rels
    assert ("Api.Services.MethodNamedBase", "ExternalMethod", "extends") in rels
    assert (
        "Api.Services.MethodNamedBase",
        "Domain.Models.BaseService.ExternalMethod",
        "extends",
    ) not in rels

    import_refs = {
        (r["file_path"], r["symbol_fqname"]) for r in res.references if r["ref_kind"] == "import"
    }
    assert ("PartA.cs", "Domain.Models") in import_refs


def test_csharp_di_controller_interface_service_reach(tmp_path: Path) -> None:
    """Red-on-base: Controller -> IOrderService -> OrderService reach via ctor & primary-ctor DI."""
    from arch_indexer.reach import query_reach

    (tmp_path / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web" />\n', encoding="utf-8"
    )
    (tmp_path / "IOrderService.cs").write_text(
        "namespace Api.Contracts;\n\n"
        "public interface IOrderService\n"
        "{\n"
        "    void Create(string item);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "AuditHelper.cs").write_text(
        "namespace Api.Services;\n\n"
        "public class AuditHelper\n"
        "{\n"
        "    public void Record(string item) {}\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "OrderService.cs").write_text(
        "using Api.Contracts;\n\n"
        "namespace Api.Services;\n\n"
        "public class OrderService : IOrderService\n"
        "{\n"
        "    /// <summary>Creates an order and records audit.</summary>\n"
        "    public void Create(string item)\n"
        "    {\n"
        "        var helper = new AuditHelper();\n"
        "        helper.Record(item);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "OrderController.cs").write_text(
        "using Api.Contracts;\n\n"
        "namespace Api.Controllers;\n\n"
        "public class OrderController\n"
        "{\n"
        "    private readonly IOrderService _svc;\n\n"
        "    public OrderController(IOrderService svc)\n"
        "    {\n"
        "        _svc = svc;\n"
        "    }\n\n"
        "    public void Post(string item)\n"
        "    {\n"
        "        _svc.Create(item);\n"
        "    }\n"
        "}\n\n"
        "public class BillingController(IOrderService primarySvc)\n"
        "{\n"
        "    public void Post(string item)\n"
        "    {\n"
        "        primarySvc.Create(item);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    rc = run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache")
    assert rc in (0, 2)

    import sqlite3

    conn = sqlite3.connect(next((tmp_path / ".cache").rglob("index.db")))
    try:
        call_refs = {
            (r[0], r[1], r[2])
            for r in conn.execute(
                'SELECT file_path, symbol_fqname, ref_role FROM "references" '
                "WHERE ref_kind = 'call'"
            ).fetchall()
        }
        assert (
            "OrderController.cs",
            "Api.Contracts.IOrderService.Create",
            "method_call",
        ) in call_refs
        assert (
            "OrderService.cs",
            "Api.Services.AuditHelper.Record",
            "method_call",
        ) in call_refs
        assert (
            "OrderService.cs",
            "Api.Services.AuditHelper",
            "constructor_call",
        ) in call_refs

        doc = conn.execute(
            "SELECT docstring FROM symbols WHERE fqname = 'Api.Services.OrderService.Create'"
        ).fetchone()
        assert doc is not None and doc[0] is not None and "Creates an order" in doc[0]

        # PR-W2-C2a will emit ASP.NET Core entrypoints; seed them here to verify reach end-to-end.
        conn.executemany(
            "INSERT INTO entrypoints "
            "(kind, name, method, route_or_trigger, file_path, line, symbol_fqname) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "http",
                    "Post",
                    "POST",
                    "/api/orders",
                    "OrderController.cs",
                    13,
                    "Api.Controllers.OrderController.Post",
                ),
                (
                    "http",
                    "Post",
                    "POST",
                    "/api/billing",
                    "OrderController.cs",
                    21,
                    "Api.Controllers.BillingController.Post",
                ),
            ],
        )
        conn.commit()
        result = query_reach(conn, "Api.Services.AuditHelper.Record")
        callers = {chain["entrypoint"]["symbol_fqname"] for chain in result["chains"]}
        assert "Api.Controllers.OrderController.Post" in callers
        assert "Api.Controllers.BillingController.Post" in callers
    finally:
        conn.close()


def test_csharp_partial_tier2_two_direction_edit_equiv(tmp_path: Path) -> None:
    """Red-on-base: two-direction C# partial Tier-2 edit-equivalence (forward & reverse)."""
    import shutil

    def _run_and_read(repo: Path, cache: Path, docs: Path, *, force_full: bool) -> dict:
        rc = run_index(
            repo,
            cache_dir=str(cache),
            docs_dir=str(docs),
            offline=True,
            force_full=force_full,
        )
        assert rc in (0, 2)
        return json.loads((docs / "graph.json").read_text(encoding="utf-8"))

    repo = tmp_path / "inc" / "app"
    repo.mkdir(parents=True)
    (repo / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk" />\n', encoding="utf-8")
    iface_file = repo / "IWorker.cs"
    iface_file.write_text(
        "namespace App.Core;\n\npublic interface IWorker\n{\n    void Run();\n}\n",
        encoding="utf-8",
    )
    impl_file = repo / "Worker.cs"
    impl_file.write_text(
        "using App.Core;\n\n"
        "namespace App.Impl;\n\n"
        "public class Worker : IWorker\n"
        "{\n"
        "    public void Run() {}\n"
        "}\n",
        encoding="utf-8",
    )
    caller_file = repo / "Runner.cs"
    caller_file.write_text(
        "using App.Core;\n\n"
        "namespace App.Host;\n\n"
        "public class Runner(IWorker worker)\n"
        "{\n"
        "    public void Execute() { worker.Run(); }\n"
        "}\n",
        encoding="utf-8",
    )

    inc_cache = tmp_path / "inc_cache"
    inc_docs = tmp_path / "inc_docs"
    _run_and_read(repo, inc_cache, inc_docs, force_full=True)

    # Direction 1 (forward context): edit Runner.cs; must still resolve IWorker.Run from IWorker.cs.
    caller_file.write_text(
        caller_file.read_text(encoding="utf-8") + "\n// touch\n",
        encoding="utf-8",
    )
    inc_graph_fwd = _run_and_read(repo, inc_cache, inc_docs, force_full=False)
    full_fwd = tmp_path / "full_fwd" / "app"
    shutil.copytree(repo, full_fwd)
    full_graph_fwd = _run_and_read(
        full_fwd, tmp_path / "ff_cache", tmp_path / "ff_docs", force_full=True
    )
    assert inc_graph_fwd == full_graph_fwd

    # Direction 2 (reverse widening): edit IWorker.cs to add a new method; Worker.cs & Runner.cs
    # must stay edit-equivalent with a fresh full index.
    iface_file.write_text(
        "namespace App.Core;\n\n"
        "public interface IWorker\n"
        "{\n"
        "    void Run();\n"
        "    void Stop();\n"
        "}\n",
        encoding="utf-8",
    )
    inc_graph_rev = _run_and_read(repo, inc_cache, inc_docs, force_full=False)
    full_rev = tmp_path / "full_rev" / "app"
    shutil.copytree(repo, full_rev)
    full_graph_rev = _run_and_read(
        full_rev, tmp_path / "fr_cache", tmp_path / "fr_docs", force_full=True
    )
    assert inc_graph_rev == full_graph_rev


def test_csharp_ast_roles_and_facts(tmp_path: Path) -> None:
    """Red-on-base: ast_roles and facts/extract support for C#."""
    from arch_indexer.core.ast_roles import RefRole, classify_ast_roles
    from arch_indexer.facts import extract_facts

    src = (
        "using Api.Core;\n"
        "namespace Api;\n"
        "[ApiController]\n"
        "public class Demo\n"
        "{\n"
        "    private readonly IService _svc;\n"
        "    public void Handle(int id)\n"
        "    {\n"
        "        var x = new Helper();\n"
        "        _svc.Run(id);\n"
        "    }\n"
        "}\n"
    )
    # line 1 col 6 -> Api (import); line 3 col 1 -> ApiController (annotation);
    # line 9 col 20 -> Helper (constructor_call); line 10 col 13 -> Run (method_call)
    roles = classify_ast_roles(src, "csharp", [(1, 6), (3, 1), (9, 20), (10, 13)])
    assert roles[(1, 6)] == RefRole.IMPORT
    assert roles[(3, 1)] == RefRole.ANNOTATION
    assert roles[(9, 20)] == RefRole.CONSTRUCTOR_CALL
    assert roles[(10, 13)] == RefRole.METHOD_CALL

    tree = Parser(Language(tscsharp.language())).parse(src.encode("utf-8"))
    facts = extract_facts(
        "csharp",
        "Demo.cs",
        src.encode("utf-8"),
        tree.root_node,
        "Api",
        known_fqnames={"Api.Core.IService", "Api.Core.IService.Run", "Api.Helper"},
        known_names={"IService": "Api.Core.IService", "Helper": "Api.Helper"},
    )
    kinds = {(f["kind"], f["name_text"]) for f in facts}
    assert ("decorator", "ApiController") in kinds
    assert ("call", "Helper") in kinds
    assert ("call", "_svc.Run") in kinds
    svc_call = next(f for f in facts if f["kind"] == "call" and f["name_text"] == "_svc.Run")
    assert svc_call["name_fqname"] == "Api.Core.IService.Run"


def test_csharp_tier2_inheritance_base_and_generics(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    a_ctrl = tmp_path / "AController.cs"
    a_ctrl.write_text(
        "namespace App;\n"
        "public class AController(ChildService svc)\n"
        "{\n"
        "    public void Handle(ChildService? opt)\n"
        "    {\n"
        "        svc.BaseMethod();\n"
        "        svc.Get<int>();\n"
        "        opt?.Get<int>();\n"
        "        Local<int>();\n"
        "    }\n"
        "    private void Local<T>() {}\n"
        "}\n",
        encoding="utf-8",
    )
    base_svc = tmp_path / "BaseService.cs"
    base_svc.write_text(
        "namespace App;\n"
        "public class BaseService\n"
        "{\n"
        "    public void BaseMethod() {}\n"
        "    public virtual void Save() {}\n"
        "    public void Get<T>() {}\n"
        "}\n",
        encoding="utf-8",
    )
    child_svc = tmp_path / "ChildService.cs"
    child_svc.write_text(
        "namespace App;\n"
        "public class ChildService : BaseService\n"
        "{\n"
        "    public override void Save()\n"
        "    {\n"
        "        base.Save();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[a_ctrl, base_svc, child_svc],
    )
    result = CSharpPlugin().index_unit_tier2(unit)
    calls = [
        (r["enclosing_fqname"], r["symbol_fqname"])
        for r in result.references
        if r["ref_kind"] == "call"
    ]

    assert ("App.AController.Handle", "App.BaseService.BaseMethod") in calls
    assert calls.count(("App.AController.Handle", "App.BaseService.Get")) == 2
    assert ("App.AController.Handle", "App.AController.Local") in calls
    assert ("App.ChildService.Save", "App.BaseService.Save") in calls
    assert ("App.ChildService.Save", "App.ChildService.Save") not in calls


def test_csharp_facts_edge_cases() -> None:
    from arch_indexer.facts import extract_facts

    src = (
        "namespace Api\n"
        "{\n"
        "    using CoreAlias = Api.Core;\n"
        "    public class Demo(IService? psvc)\n"
        "    {\n"
        "        private readonly IService? _svc;\n"
        "        public IService? PropSvc { get; }\n"
        "        public void Handle(IService? paramSvc, OrderHandler handler, "
        "string path, WebApp app)\n"
        "        {\n"
        "            IService? localSvc = null;\n"
        "            _svc.Run();\n"
        "            PropSvc.Run();\n"
        "            psvc.Run();\n"
        "            paramSvc.Run();\n"
        "            localSvc.Run();\n"
        "            _svc.Get<Order>();\n"
        "            _svc?.Get<Order>();\n"
        "            Helper<Order>();\n"
        '            app.MapGet("/orders", handler.GetOrders);\n'
        '            if (path.StartsWith("/api") || path.Equals("/health")) {}\n'
        "        }\n"
        "        private void Helper<T>() {}\n"
        "    }\n"
        "}\n"
    )
    tree = Parser(Language(tscsharp.language())).parse(src.encode("utf-8"))
    facts = extract_facts(
        "csharp",
        "Demo.cs",
        src.encode("utf-8"),
        tree.root_node,
        "Api",
        known_fqnames={
            "Api.Core.IService",
            "Api.Core.IService.Run",
            "Api.Core.IService.Get",
            "Api.OrderHandler",
            "Api.OrderHandler.GetOrders",
            "Api.Demo.Helper",
        },
        known_names={
            "IService": "Api.Core.IService",
            "OrderHandler": "Api.OrderHandler",
        },
    )

    imports = [f for f in facts if f["kind"] == "import"]
    assert any(
        f["name_text"] == "Api.Core"
        and json.loads(f["args_json"] or "{}").get("alias") == "CoreAlias"
        for f in imports
    )

    calls = [(f["name_text"], f["name_fqname"]) for f in facts if f["kind"] == "call"]
    for target in ("_svc.Run", "PropSvc.Run", "psvc.Run", "paramSvc.Run", "localSvc.Run"):
        assert (target, "Api.Core.IService.Run") in calls
    assert calls.count(("_svc.Get", "Api.Core.IService.Get")) == 2
    assert ("Helper", "Api.Demo.Helper") in calls

    registers = [f for f in facts if f["kind"] == "register"]
    assert any(
        f["name_text"] == "app.MapGet"
        and any(
            a.get("kind") == "ref" and a.get("ref_fqname") == "Api.OrderHandler.GetOrders"
            for a in json.loads(f["args_json"] or "[]")
        )
        for f in registers
    )

    compares = {(f["name_text"], f["receiver_text"]) for f in facts if f["kind"] == "compare"}
    assert ("path", "prefix") in compares
    assert ("path", "eq") in compares


def test_csharp_named_args_and_ast_roles_generics_nullable() -> None:
    from arch_indexer.core.ast_roles import RefRole, classify_ast_roles
    from arch_indexer.facts import extract_facts

    src = (
        "namespace Api;\n"
        '[Authorize(Roles = "Admin")]\n'
        '[HttpGet(Name: "x")]\n'
        "public class C\n"
        "{\n"
        "    private IService? _svc;\n"
        "    public IService? Svc { get; }\n"
        "    public List<Order> Handle(IService? opt)\n"
        "    {\n"
        '        Foo(bar: "baz");\n'
        "        Local<int>();\n"
        "        _svc.Get<int>();\n"
        "        opt?.Get<int>();\n"
        "        Bar(x = 1);\n"
        "        return new List<Order>();\n"
        "    }\n"
        "}\n"
    )
    roles = classify_ast_roles(
        src,
        "csharp",
        [
            (6, 12),  # IService in field
            (7, 11),  # IService in property
            (8, 11),  # List in method return
            (8, 16),  # Order in method return type arg
            (8, 30),  # IService in param
            (11, 8),  # Local in Local<int>()
            (12, 13),  # Get in _svc.Get<int>()
            (13, 13),  # Get in opt?.Get<int>()
        ],
    )
    assert roles[(6, 12)] == RefRole.TYPE_REF
    assert roles[(7, 11)] == RefRole.TYPE_REF
    assert roles[(8, 11)] == RefRole.TYPE_REF
    assert roles[(8, 16)] == RefRole.TYPE_REF
    assert roles[(8, 30)] == RefRole.TYPE_REF
    assert roles[(11, 8)] == RefRole.METHOD_CALL
    assert roles[(12, 13)] == RefRole.METHOD_CALL
    assert roles[(13, 13)] == RefRole.METHOD_CALL

    tree = Parser(Language(tscsharp.language())).parse(src.encode("utf-8"))
    facts = extract_facts("csharp", "C.cs", src.encode("utf-8"), tree.root_node, "Api")
    decs = {
        f["name_text"]: json.loads(f["args_json"] or "[]")
        for f in facts
        if f["kind"] == "decorator"
    }
    assert decs["Authorize"] == [{"kind": "literal", "name": "Roles", "pos": 0, "text": '"Admin"'}]
    assert decs["HttpGet"] == [{"kind": "literal", "name": "Name", "pos": 0, "text": '"x"'}]
    foo_call = next(f for f in facts if f["kind"] == "call" and f["name_text"] == "Foo")
    assert json.loads(foo_call["args_json"] or "[]") == [
        {"kind": "literal", "name": "bar", "pos": 0, "text": '"baz"'}
    ]
    bar_call = next(f for f in facts if f["kind"] == "call" and f["name_text"] == "Bar")
    assert json.loads(bar_call["args_json"] or "[]") == [{"kind": "other", "pos": 0, "text": "x=1"}]


def test_aspnet_core_controller_routing_and_auth(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    base_ctrl = tmp_path / "ApiControllerBase.cs"
    base_ctrl.write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "[ApiController]\n"
        "[Authorize]\n"
        '[Route("api/[controller]")]\n'
        "public abstract class ApiControllerBase : ControllerBase {}\n",
        encoding="utf-8",
    )
    users_ctrl = tmp_path / "UsersController.cs"
    users_ctrl.write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "public class UsersController : ApiControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public void ListUsers() {}\n"
        "\n"
        '    [HttpGet("{id:int}", Name = "GetUser")]\n'
        "    [AllowAnonymous]\n"
        "    public void GetUser(int id) {}\n"
        "\n"
        '    [HttpPost("create")]\n'
        '    [Authorize(Roles = "Admin")]\n'
        "    public void CreateUser() {}\n"
        "\n"
        '    [HttpGet("/health")]\n'
        "    [AllowAnonymous]\n"
        "    public void Health() {}\n"
        "\n"
        '    [HttpDelete("{id}")]\n'
        "    public void DeleteUser(int id) {}\n"
        "\n"
        "    [NonAction]\n"
        '    [HttpGet("ignored")]\n'
        "    public void Helper() {}\n"
        "}\n",
        encoding="utf-8",
    )
    admin_ctrl = tmp_path / "ReportsController.cs"
    admin_ctrl.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Area("Admin")]\n'
        '[Route("[area]/[controller]/[action]")]\n'
        "[Controller]\n"
        "public class ReportsController\n"
        "{\n"
        "    [HttpGet]\n"
        "    public void SummaryAsync() {}\n"
        "\n"
        '    [AcceptVerbs("GET", "HEAD", Route = "~/ping")]\n'
        "    public void Ping() {}\n"
        "}\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[base_ctrl, users_ctrl, admin_ctrl],
    )
    result = CSharpPlugin().index_unit_tier2(unit)
    eps = {
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]): json.loads(
            ep["auth_symbols_json"]
        )
        for ep in result.entrypoints
        if ep["kind"] == "http"
    }

    assert ("GET", "/api/Users", "App.Controllers.UsersController.ListUsers") in eps
    assert eps[("GET", "/api/Users", "App.Controllers.UsersController.ListUsers")] == ["Authorize"]

    assert ("GET", "/api/Users/{id:int}", "App.Controllers.UsersController.GetUser") in eps
    assert eps[("GET", "/api/Users/{id:int}", "App.Controllers.UsersController.GetUser")] == []

    assert ("POST", "/api/Users/create", "App.Controllers.UsersController.CreateUser") in eps
    assert eps[("POST", "/api/Users/create", "App.Controllers.UsersController.CreateUser")] == [
        "Authorize",
        'Authorize(Roles = "Admin")',
    ]

    assert ("GET", "/health", "App.Controllers.UsersController.Health") in eps
    assert eps[("GET", "/health", "App.Controllers.UsersController.Health")] == []

    assert ("DELETE", "/api/Users/{id}", "App.Controllers.UsersController.DeleteUser") in eps
    assert eps[("DELETE", "/api/Users/{id}", "App.Controllers.UsersController.DeleteUser")] == [
        "Authorize"
    ]

    assert not any(sym.endswith(".Helper") for _, _, sym in eps)

    assert (
        "GET",
        "/Admin/Reports/Summary",
        "App.Controllers.ReportsController.SummaryAsync",
    ) in eps
    assert ("GET", "/ping", "App.Controllers.ReportsController.Ping") in eps
    assert ("HEAD", "/ping", "App.Controllers.ReportsController.Ping") in eps
    assert len(eps) == 8


def test_aspnet_core_controller_partial_tier2_inherits_base_route(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    base_ctrl = tmp_path / "ApiControllerBase.cs"
    base_ctrl.write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "[ApiController]\n"
        "[Authorize]\n"
        '[Route("api/[controller]")]\n'
        "public abstract class ApiControllerBase : ControllerBase {}\n",
        encoding="utf-8",
    )
    items_ctrl = tmp_path / "ItemsController.cs"
    items_ctrl.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "public class ItemsController : ApiControllerBase\n"
        "{\n"
        '    [HttpGet("{id}")]\n'
        "    public void GetItem(int id) {}\n"
        "}\n",
        encoding="utf-8",
    )

    partial_unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[items_ctrl],
    )
    result = CSharpPlugin().index_unit_tier2(
        partial_unit,
        symbol_context={
            "fqnames": {"csharp": []},
            "unit_files": {"csharp:app": [base_ctrl, items_ctrl]},
        },
    )
    assert len(result.entrypoints) == 1
    ep = result.entrypoints[0]
    assert ep["method"] == "GET"
    assert ep["route_or_trigger"] == "/api/Items/{id}"
    assert ep["symbol_fqname"] == "App.Controllers.ItemsController.GetItem"
    assert json.loads(ep["auth_symbols_json"]) == ["Authorize"]


def test_aspnet_core_controller_edge_cases(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    part1 = tmp_path / "OrdersController.cs"
    part1.write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "[ApiController]\n"
        "[Authorize]\n"
        '[Area(areaName: "Sales")]\n'
        '[Route(template: "[area]/[controller]")]\n'
        "public partial class OrdersController\n"
        "{\n"
        "    [HttpGet]\n"
        '    [Route("{id:int}")]\n'
        "    public void GetById(int id) {}\n"
        "\n"
        '    [AcceptVerbs("GET", "HEAD")]\n'
        '    [Route("ping")]\n'
        "    public void Ping() {}\n"
        "}\n",
        encoding="utf-8",
    )
    part2 = tmp_path / "OrdersController.Admin.cs"
    part2.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "public partial class OrdersController\n"
        "{\n"
        '    [HttpGet(template: "[action]")]\n'
        '    [ActionName(name: "Details")]\n'
        "    public void GetDetails() {}\n"
        "\n"
        '    [HttpPost("[action]")]\n'
        "    [ActionName(nameof(Submit))]\n"
        "    public void Submit() {}\n"
        "}\n",
        encoding="utf-8",
    )

    full_unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[part1, part2],
    )
    full_res = CSharpPlugin().index_unit_tier2(full_unit)
    eps = {
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]): json.loads(
            ep["auth_symbols_json"]
        )
        for ep in full_res.entrypoints
        if ep["kind"] == "http"
    }

    assert eps[("GET", "/Sales/Orders/{id:int}", "App.Controllers.OrdersController.GetById")] == [
        "Authorize"
    ]
    assert eps[("GET", "/Sales/Orders/ping", "App.Controllers.OrdersController.Ping")] == [
        "Authorize"
    ]
    assert eps[("HEAD", "/Sales/Orders/ping", "App.Controllers.OrdersController.Ping")] == [
        "Authorize"
    ]
    assert eps[("GET", "/Sales/Orders/Details", "App.Controllers.OrdersController.GetDetails")] == [
        "Authorize"
    ]
    assert eps[("POST", "/Sales/Orders/Submit", "App.Controllers.OrdersController.Submit")] == [
        "Authorize"
    ]
    assert len(eps) == 5

    partial_unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[part2],
    )
    partial_res = CSharpPlugin().index_unit_tier2(
        partial_unit,
        symbol_context={
            "fqnames": {"csharp": []},
            "unit_files": {"csharp:app": [part1, part2]},
        },
    )
    partial_eps = {
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]): json.loads(
            ep["auth_symbols_json"]
        )
        for ep in partial_res.entrypoints
        if ep["kind"] == "http"
    }
    assert partial_eps == {
        ("GET", "/Sales/Orders/Details", "App.Controllers.OrdersController.GetDetails"): [
            "Authorize"
        ],
        ("POST", "/Sales/Orders/Submit", "App.Controllers.OrdersController.Submit"): ["Authorize"],
    }


def test_aspnet_core_stacked_route_and_ancestor_allow_anonymous(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    base_auth = tmp_path / "BaseController.Auth.cs"
    base_auth.write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "[Authorize]\n"
        "public abstract partial class BaseController : ControllerBase {}\n",
        encoding="utf-8",
    )
    base_anon = tmp_path / "BaseController.Anon.cs"
    base_anon.write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "namespace App.Controllers;\n"
        "[AllowAnonymous]\n"
        "public abstract partial class BaseController {}\n",
        encoding="utf-8",
    )
    derived = tmp_path / "ItemsController.cs"
    derived.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Route("items")]\n'
        "public class ItemsController : BaseController\n"
        "{\n"
        '    [HttpGet("list")]\n'
        '    [Route("all")]\n'
        "    public void List() {}\n"
        "}\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[base_auth, base_anon, derived],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    eps = {
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]): json.loads(
            ep["auth_symbols_json"]
        )
        for ep in res.entrypoints
        if ep["kind"] == "http"
    }
    assert eps == {
        ("GET", "/items/list", "App.Controllers.ItemsController.List"): [],
        ("GET", "/items/all", "App.Controllers.ItemsController.List"): [],
    }


def test_aspnet_core_controller_include_tests_flag(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    test_dir = tmp_path / "tests"
    test_dir.mkdir()
    test_ctrl = test_dir / "FakeOrdersController.cs"
    test_ctrl.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Tests;\n"
        "[ApiController]\n"
        '[Route("api/[controller]")]\n'
        "public class FakeOrdersController : ControllerBase\n"
        "{\n"
        "    [HttpGet]\n"
        "    public void List() {}\n"
        "}\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:tests",
        name="tests",
        language="csharp",
        root_dir=tmp_path,
        files=[test_ctrl],
    )
    plugin = CSharpPlugin()
    assert plugin.index_unit_tier2(unit, include_tests=False).entrypoints == []

    res = plugin.index_unit_tier2(unit, include_tests=True)
    assert [
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"])
        for ep in res.entrypoints
        if ep["kind"] == "http"
    ] == [("GET", "/api/FakeOrders", "App.Tests.FakeOrdersController.List")]


def test_aspnet_core_verbless_action_under_class_route(tmp_path: Path) -> None:
    # ASP.NET Core docs ("Attribute routing for REST APIs"): when a controller has a
    # class-level [Route], every action is attribute-routed and an action without an
    # HTTP verb attribute matches any verb on the controller template.
    from arch_indexer.plugins.base import IndexUnit

    users = tmp_path / "UsersController.cs"
    users.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        '[Area("Admin")]\n'
        '[Route("[area]/[controller]/[action]")]\n'
        "public class UsersController : Controller\n"
        "{\n"
        "    public IActionResult Index() => View();\n"
        "    [HttpGet]\n"
        "    public IActionResult Details() => View();\n"
        "    [NonAction]\n"
        "    public void Hidden() {}\n"
        "    public static void Helper() {}\n"
        "    private void Internal() {}\n"
        "}\n",
        encoding="utf-8",
    )
    home = tmp_path / "HomeController.cs"
    home.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "public class HomeController : Controller\n"
        "{\n"
        "    public IActionResult Index() => View();\n"
        "}\n",
        encoding="utf-8",
    )
    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[users, home],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    eps = {
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"])
        for ep in res.entrypoints
        if ep["kind"] == "http"
    }
    assert eps == {
        ("ANY", "/Admin/Users/Index", "App.Controllers.UsersController.Index"),
        ("GET", "/Admin/Users/Details", "App.Controllers.UsersController.Details"),
    }


def test_aspnet_minimal_api_and_mapgroup(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    handlers = tmp_path / "TodoHandlers.cs"
    handlers.write_text(
        "namespace App.Api;\n"
        "public static class TodoHandlers\n"
        "{\n"
        '    public static string List() => "ok";\n'
        '    public static string Create() => "created";\n'
        "}\n",
        encoding="utf-8",
    )
    program = tmp_path / "Program.cs"
    program.write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "using App.Api;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        'app.MapGet("/health", () => "ok");\n'
        'app.MapPost("/items", TodoHandlers.Create).RequireAuthorization("Admin");\n'
        'app.MapPut("/items/{id}", (int id) => id);\n'
        'app.MapDelete("/items/{id}", (int id) => id);\n'
        'app.MapPatch("/items/{id}", (int id) => id);\n'
        'app.MapMethods("/ping", new[] { "GET", "HEAD" }, () => "pong");\n'
        'var api = app.MapGroup("/api/v1").RequireAuthorization();\n'
        'api.MapGet("/users", TodoHandlers.List);\n'
        'api.MapGet("/public", () => "pub").AllowAnonymous();\n'
        'var v2 = api.MapGroup("/v2");\n'
        'v2.MapPost("/orders", () => "ord");\n'
        'app.MapGroup("/admin").MapGet("/stats", () => "stats").RequireAuthorization("Ops");\n'
        "app.Run();\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[handlers, program],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    http_eps = {
        (ep["method"], ep["route_or_trigger"]): json.loads(ep["auth_symbols_json"])
        for ep in res.entrypoints
        if ep["kind"] == "http"
    }
    assert http_eps == {
        ("GET", "/health"): [],
        ("POST", "/items"): ['RequireAuthorization("Admin")'],
        ("PUT", "/items/{id}"): [],
        ("DELETE", "/items/{id}"): [],
        ("PATCH", "/items/{id}"): [],
        ("GET", "/ping"): [],
        ("HEAD", "/ping"): [],
        ("GET", "/api/v1/users"): ["RequireAuthorization"],
        ("GET", "/api/v1/public"): [],
        ("POST", "/api/v1/v2/orders"): ["RequireAuthorization"],
        ("GET", "/admin/stats"): ['RequireAuthorization("Ops")'],
    }
    by_route = {
        (ep["method"], ep["route_or_trigger"]): ep for ep in res.entrypoints if ep["kind"] == "http"
    }
    assert by_route[("POST", "/items")]["symbol_fqname"] == "App.Api.TodoHandlers.Create"
    assert by_route[("GET", "/api/v1/users")]["symbol_fqname"] == "App.Api.TodoHandlers.List"


def test_aspnet_minimal_api_handler_first_and_group_auth_statement(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    endpoints = tmp_path / "TodoEndpoints.cs"
    endpoints.write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "using Microsoft.AspNetCore.Routing;\n"
        "namespace App.Endpoints;\n"
        "public class TodoEndpoints\n"
        "{\n"
        "    public static void Map(RouteGroupBuilder groupBuilder)\n"
        "    {\n"
        "        groupBuilder.RequireAuthorization();\n"
        "        groupBuilder.MapPost(CreateTodo);\n"
        '        groupBuilder.MapPut(UpdateTodo, "{id}");\n'
        "    }\n"
        "    public static void CreateTodo() {}\n"
        "    public static void UpdateTodo(int id) {}\n"
        "}\n",
        encoding="utf-8",
    )
    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[endpoints],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    http_eps = {
        (ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]): json.loads(
            ep["auth_symbols_json"]
        )
        for ep in res.entrypoints
        if ep["kind"] == "http"
    }
    assert http_eps == {
        ("POST", "/", "App.Endpoints.TodoEndpoints.CreateTodo"): ["RequireAuthorization"],
        ("PUT", "/{id}", "App.Endpoints.TodoEndpoints.UpdateTodo"): ["RequireAuthorization"],
    }


def test_csharp_program_main_and_top_level_statements(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    top_level = tmp_path / "Program.cs"
    top_level.write_text(
        'using System;\nConsole.WriteLine("boot");\nConsole.WriteLine("ready-to-serve");\n',
        encoding="utf-8",
    )
    explicit_main_dir = tmp_path / "Explicit"
    explicit_main_dir.mkdir()
    explicit_main = explicit_main_dir / "Program.cs"
    explicit_main.write_text(
        "namespace ExplicitApp;\n"
        "public class Program\n"
        "{\n"
        "    public static void Main(string[] args)\n"
        "    {\n"
        "        System.Console.WriteLine(args.Length);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[top_level, explicit_main],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    mains = [
        (ep["file_path"], ep["name"], ep["symbol_fqname"])
        for ep in res.entrypoints
        if ep["kind"] == "main"
    ]
    assert ("Program.cs", "Program", "Program.<Main>$") in mains
    assert ("Explicit/Program.cs", "Main", "ExplicitApp.Program.Main") in mains
    prog_sym = next(s for s in res.symbols if s["fqname"] == "Program.<Main>$")
    assert prog_sym["start_line"] == 2
    assert prog_sym["end_line"] == 3
    assert prog_sym["end_col"] == len('Console.WriteLine("ready-to-serve");')


def test_csharp_background_service_and_hosted_service(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    workers = tmp_path / "Workers.cs"
    workers.write_text(
        "using System.Threading;\n"
        "using System.Threading.Tasks;\n"
        "using Microsoft.Extensions.Hosting;\n"
        "namespace App.Workers;\n"
        "public abstract class BaseWorker : BackgroundService\n"
        "{\n"
        "}\n"
        "public class SyncWorker : BaseWorker\n"
        "{\n"
        "    protected override Task ExecuteAsync(CancellationToken ct) => Task.CompletedTask;\n"
        "}\n"
        "public class PollerHosted : IHostedService\n"
        "{\n"
        "    public Task StartAsync(CancellationToken ct) => Task.CompletedTask;\n"
        "    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;\n"
        "}\n",
        encoding="utf-8",
    )
    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[workers],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    jobs = {(ep["kind"], ep["name"], ep["symbol_fqname"]) for ep in res.entrypoints}
    assert ("job", "ExecuteAsync", "App.Workers.SyncWorker.ExecuteAsync") in jobs
    assert ("job", "StartAsync", "App.Workers.PollerHosted.StartAsync") in jobs
    assert not any("BaseWorker" in ep["symbol_fqname"] for ep in res.entrypoints)


def test_csharp_azure_function_entrypoints(tmp_path: Path) -> None:
    from arch_indexer.plugins.base import IndexUnit

    funcs = tmp_path / "OrderFunctions.cs"
    funcs.write_text(
        "using Microsoft.Azure.Functions.Worker;\n"
        "namespace App.Functions;\n"
        "public class OrderFunctions\n"
        "{\n"
        '    [Function("ProcessOrder")]\n'
        '    public void Run([QueueTrigger("orders")] string msg) {}\n'
        '    [Function("NightlyCleanup")]\n'
        '    public void Cleanup([TimerTrigger("0 0 * * * *")] object timer) {}\n'
        '    [FunctionName("LegacyFunc")]\n'
        "    public void Legacy() {}\n"
        "}\n",
        encoding="utf-8",
    )
    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[funcs],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    fn_eps = {
        (ep["kind"], ep["name"], ep["route_or_trigger"], ep["symbol_fqname"])
        for ep in res.entrypoints
    }
    assert ("queue", "Run", "ProcessOrder", "App.Functions.OrderFunctions.Run") in fn_eps
    assert (
        "scheduled",
        "Cleanup",
        "NightlyCleanup",
        "App.Functions.OrderFunctions.Cleanup",
    ) in fn_eps
    assert ("job", "Legacy", "LegacyFunc", "App.Functions.OrderFunctions.Legacy") in fn_eps


def test_aspnet_minimal_api_callbacks_named_args_prefixless_group_and_multiline_span(
    tmp_path: Path,
) -> None:
    from arch_indexer.plugins.base import IndexUnit

    handlers = tmp_path / "TodoHandlers.cs"
    handlers.write_text(
        "namespace App.Api;\n"
        "public static class TodoHandlers\n"
        "{\n"
        '    public static string List() => "ok";\n'
        "}\n",
        encoding="utf-8",
    )
    program = tmp_path / "Program.cs"
    program.write_text(
        "using Microsoft.AspNetCore.Builder;\n"
        "using App.Api;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "var app = builder.Build();\n"
        "app.UseEndpoints(endpoints => {\n"
        '    endpoints.MapGet("/health", () => "ok");\n'
        "});\n"
        "Configure(b => {\n"
        '    b.MapPost("/cb", () => "cb");\n'
        "});\n"
        'var named = app.MapGroup(prefix: "/api");\n'
        'named.MapGet(pattern: "/items", handler: TodoHandlers.List)'
        '.RequireAuthorization(policyNames: "Admin");\n'
        'var authed = app.RequireAuthorization("Ops");\n'
        'authed.MapGet("/secret", () => "secret");\n'
        "app\n"
        '    .MapGroup("/admin")\n'
        '    .MapGet("/stats", () => "stats");\n'
        "app.Run();\n",
        encoding="utf-8",
    )

    unit = IndexUnit(
        unit_id="csharp:app",
        name="app",
        language="csharp",
        root_dir=tmp_path,
        files=[handlers, program],
    )
    res = CSharpPlugin().index_unit_tier2(unit)
    by_route = {
        (ep["method"], ep["route_or_trigger"]): ep for ep in res.entrypoints if ep["kind"] == "http"
    }
    assert ("GET", "/health") in by_route
    assert ("POST", "/cb") in by_route
    assert by_route[("GET", "/api/items")]["symbol_fqname"] == "App.Api.TodoHandlers.List"
    assert json.loads(by_route[("GET", "/api/items")]["auth_symbols_json"]) == [
        'RequireAuthorization("Admin")'
    ]
    assert json.loads(by_route[("GET", "/secret")]["auth_symbols_json"]) == [
        'RequireAuthorization("Ops")'
    ]
    stats_ep = by_route[("GET", "/admin/stats")]
    assert stats_ep["line"] == 17
    assert stats_ep["col"] == len("    .")
