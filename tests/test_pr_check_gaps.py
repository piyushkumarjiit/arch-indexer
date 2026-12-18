# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-4 gaps: C#/.csproj/.proto/OpenAPI diff detection and coverage diagnostics."""

from __future__ import annotations

import subprocess
from pathlib import Path

from arch_indexer.checks.pr_check import _is_code_or_config_file, run_pr_check
from arch_indexer.checks.pr_check_render import MAX_MARKDOWN_CHARS, format_pr_check_markdown


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path, files: dict[str, str], msg: str = "base") -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _commit_files(repo, files, msg)
    return repo


def _commit_files(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def test_pr_check_detects_csharp_only_and_csproj_changes(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "Api.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
                "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
                "</Project>\n"
            ),
            "Controllers/UsersController.cs": (
                "using Microsoft.AspNetCore.Authorization;\n"
                "using Microsoft.AspNetCore.Mvc;\n"
                "namespace Api.Controllers;\n"
                "[ApiController]\n"
                '[Route("api/users")]\n'
                "public class UsersController : ControllerBase\n"
                "{\n"
                "    [Authorize]\n"
                "    [HttpGet]\n"
                '    public IActionResult List() => Ok("ok");\n'
                "}\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "Controllers/UsersController.cs": (
                "using Microsoft.AspNetCore.Authorization;\n"
                "using Microsoft.AspNetCore.Mvc;\n"
                "namespace Api.Controllers;\n"
                "[ApiController]\n"
                '[Route("api/users")]\n'
                "public class UsersController : ControllerBase\n"
                "{\n"
                "    [Authorize]\n"
                "    [HttpGet]\n"
                '    public IActionResult List() => Ok("ok");\n'
                "    [HttpPost]\n"
                '    public IActionResult Create() => Ok("created");\n'
                "}\n"
            ),
        },
        "add unprotected post action",
    )

    report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert report["status"] == "ok"
    assert report["delta"]["changed_files"] == 1
    assert any(
        f["category"] == "NEW_UNPROTECTED_MUTATING_ROUTE" and f["in_diff"]
        for f in report["findings"]
    )
    assert any(
        ep.get("method") == "POST" and "/api/users" in str(ep.get("route_or_trigger", ""))
        for ep in report["blast_radius"]["impacted_entrypoints"]
    )

    # .csproj / .sln / Directory.Build.props / Directory.Packages.props also trigger indexing
    _commit_files(
        repo,
        {
            "Api.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
                "  <PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup>\n"
                "</Project>\n"
            ),
        },
        "bump target framework",
    )
    csproj_report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert csproj_report["status"] == "ok"
    assert _is_code_or_config_file("App.sln", repo, "docs")
    assert _is_code_or_config_file("Directory.Build.props", repo, "docs")
    assert _is_code_or_config_file("Directory.Packages.props", repo, "docs")
    assert _is_code_or_config_file("packages.config", repo, "docs")

    _commit_files(
        repo,
        {
            "packages.config": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<packages>\n"
                '  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" />\n'
                "</packages>\n"
            ),
        },
        "add packages.config",
    )
    pkg_cfg_report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert pkg_cfg_report["status"] == "ok"


def test_pr_check_detects_proto_and_openapi_spec_changes(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "proto/orders.proto": (
                'syntax = "proto3";\n'
                "package orders;\n"
                "service OrderService {\n"
                "  rpc GetOrder (GetOrderReq) returns (GetOrderResp);\n"
                "}\n"
                "message GetOrderReq { string id = 1; }\n"
                "message GetOrderResp { string id = 1; }\n"
            ),
            "api/openapi.yaml": (
                'openapi: "3.0.3"\n'
                "info:\n"
                "  title: Orders\n"
                '  version: "1.0"\n'
                "paths:\n"
                "  /orders:\n"
                "    get:\n"
                "      responses:\n"
                '        "200":\n'
                "          description: ok\n"
            ),
            "config/plain.yaml": "feature_flag: false\n",
        },
    )

    # Plain non-OpenAPI YAML change still short-circuits to no_code_changes
    _commit_files(repo, {"config/plain.yaml": "feature_flag: true\n"}, "plain yaml edit")
    plain_report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert plain_report["status"] == "no_code_changes"
    assert plain_report["coverage_diagnostics"] == []

    # .proto-only PR triggers indexing instead of no_code_changes
    _commit_files(
        repo,
        {
            "proto/orders.proto": (
                'syntax = "proto3";\n'
                "package orders;\n"
                "service OrderService {\n"
                "  rpc GetOrder (GetOrderReq) returns (GetOrderResp);\n"
                "  rpc CreateOrder (GetOrderReq) returns (GetOrderResp);\n"
                "}\n"
                "message GetOrderReq { string id = 1; }\n"
                "message GetOrderResp { string id = 1; }\n"
            ),
        },
        "add CreateOrder rpc",
    )
    proto_report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert proto_report["status"] == "ok"

    # OpenAPI YAML-only PR triggers indexing instead of no_code_changes
    _commit_files(
        repo,
        {
            "api/openapi.yaml": (
                'openapi: "3.0.3"\n'
                "info:\n"
                "  title: Orders\n"
                '  version: "1.0"\n'
                "paths:\n"
                "  /orders:\n"
                "    get:\n"
                "      responses:\n"
                '        "200":\n'
                "          description: ok\n"
                "    post:\n"
                "      responses:\n"
                '        "201":\n'
                "          description: created\n"
            ),
        },
        "add post /orders to openapi spec",
    )
    oas_report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert oas_report["status"] == "ok"

    # Deleting an OpenAPI spec still triggers indexing instead of no_code_changes
    (repo / "api/openapi.yaml").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "delete openapi spec")
    deleted_oas_report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert deleted_oas_report["status"] == "ok"


def test_pr_check_surfaces_coverage_diagnostics_in_json_and_markdown(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "requirements.txt": "falcon==3.1.3\n",
            "app.py": (
                "import falcon\n"
                "class PingResource:\n"
                "    def on_get(self, req, resp):\n"
                "        resp.text = 'pong'\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "app.py": (
                "import falcon\n"
                "class PingResource:\n"
                "    def on_get(self, req, resp):\n"
                "        resp.text = 'pong-v2'\n"
            ),
        },
        "update falcon handler",
    )

    report = run_pr_check(repo, base="HEAD^1", offline=True)
    assert report["status"] == "ok"
    diags = report["coverage_diagnostics"]
    assert len(diags) >= 1
    assert any(
        d.get("reason") == "unsupported_framework" and d.get("framework") == "falcon" for d in diags
    )

    # Even with 0 findings and 0 impacted entrypoints, Markdown renders Coverage warnings
    md = format_pr_check_markdown(report)
    assert "Coverage warnings" in md
    assert "unsupported_framework" in md
    assert "falcon" in md
    assert len(md) <= MAX_MARKDOWN_CHARS

    # Large number of coverage diagnostics still respects MAX_MARKDOWN_CHARS & balanced <details>
    bloated_report = {
        **report,
        "coverage_diagnostics": [
            {
                "unit_id": f"unit:{i}",
                "reason": "framework_detected_no_routes" if i % 2 else "unsupported_framework",
                "framework": f"fw-{i}-" + ("x" * 200),
                "manifest_evidence": {"file": f"svc_{i}/requirements.txt", "line": i + 1},
                "candidate_route_files": [],
            }
            for i in range(40)
        ],
    }
    bloated_md = format_pr_check_markdown(bloated_report)
    assert len(bloated_md) <= MAX_MARKDOWN_CHARS
    assert "Coverage warnings (40)" in bloated_md
    assert bloated_md.count("<details>") == bloated_md.count("</details>")
