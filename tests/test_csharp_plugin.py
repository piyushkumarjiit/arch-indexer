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
