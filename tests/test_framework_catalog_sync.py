"""Tests for PR-9: framework catalog sync, unified matrix CLI, and JS/TS ORM rules."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from arch_indexer import cli
from arch_indexer.core.framework_detect import _FRAMEWORK_CATALOG, detect_framework_coverage
from arch_indexer.core.plugin_types import ecosystem_for_language
from arch_indexer.core.route_rules import (
    generate_full_coverage_matrix,
    load_builtin_route_packs,
    render_full_coverage_matrix_markdown,
)
from arch_indexer.core.rule_engine import load_builtin_boundary_rules, match_boundary_rule


def test_every_builtin_http_route_pack_is_marked_supported_in_framework_detect() -> None:
    packs = [p for p in load_builtin_route_packs() if p.kind == "http"]
    assert packs
    for pack in packs:
        eco = ecosystem_for_language(pack.language)
        assert eco is not None, f"Missing ecosystem mapping for {pack.language}"
        catalog = _FRAMEWORK_CATALOG[eco]
        assert pack.manifest_packages, f"HTTP pack {pack.id} has no manifest_packages"
        for raw_pkg in pack.manifest_packages:
            pkg = raw_pkg.strip().strip('"').strip("'").lower()
            assert pkg in catalog, f"Package {pkg!r} from {pack.id} missing from {eco} catalog"
            fw, supported = catalog[pkg]
            assert fw == pack.framework
            assert supported is True, f"{pack.id} package {pkg!r} must be supported=True"


def test_koa_hono_fiber_loco_poem_connect_grpc_emit_no_routes_not_unsupported(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"koa": "^2.15.0", "hono": "^4.0.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text(
        "module example.com/svc\n\nrequire (\n"
        "\tgithub.com/gofiber/fiber/v2 v2.52.0\n"
        "\tconnectrpc.com/connect v1.16.0\n"
        "\tgoogle.golang.org/grpc v1.64.0\n"
        ")\n",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "svc"\nversion = "0.1.0"\n\n'
        '[dependencies]\nloco-rs = "0.12"\npoem = "3.0"\n',
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>io.quarkus</groupId><artifactId>quarkus-rest</artifactId>"
        "</dependency></dependencies></project>\n",
        encoding="utf-8",
    )
    files = [
        {"path": "src/app.ts", "language": "typescript", "unit_id": "ts:api", "ecosystem": "npm"},
        {"path": "main.go", "language": "go", "unit_id": "go:root", "ecosystem": "go"},
        {"path": "src/main.rs", "language": "rust", "unit_id": "rust:svc", "ecosystem": "cargo"},
        {
            "path": "src/Main.java",
            "language": "java",
            "unit_id": "java:svc",
            "ecosystem": "maven",
        },
    ]
    diags = detect_framework_coverage(tmp_path, files, entrypoint_rows=[])
    by_fw = {d["framework"]: d for d in diags}
    expected = {"koa", "hono", "fiber", "connect", "grpc", "loco", "poem", "quarkus"}
    assert expected <= set(by_fw)
    for fw in expected:
        assert by_fw[fw]["reason"] == "framework_detected_no_routes", (
            f"Expected framework_detected_no_routes for {fw}, got {by_fw[fw]}"
        )


def test_query_frameworks_cli_json_and_markdown_deterministic(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    empty_dir = tmp_path / "unindexed_repo"
    empty_dir.mkdir()

    monkeypatch.setattr(
        sys,
        "argv",
        ["arch-indexer", "query", str(empty_dir), "frameworks", "--format", "json"],
    )
    assert cli.main() == 0
    json_out_1 = capsys.readouterr().out

    monkeypatch.setattr(
        sys,
        "argv",
        ["arch-indexer", "query", str(empty_dir), "frameworks", "--format", "json"],
    )
    assert cli.main() == 0
    json_out_2 = capsys.readouterr().out
    assert json_out_1 == json_out_2

    rows = json.loads(json_out_1)
    assert rows == generate_full_coverage_matrix()
    sources = {r["source_kind"] for r in rows}
    assert sources == {"plugin", "idl", "pack"}
    fws = {r["framework"] for r in rows}
    assert {"fastapi", "express", "gin", "spring-web", "axum", "aspnet-core"} <= fws
    assert {"connect", "grpc", "openapi"} <= fws
    assert {"litestar", "hono", "koa", "fiber", "loco", "poem", "celery"} <= fws

    monkeypatch.setattr(
        sys,
        "argv",
        ["arch-indexer", "query", str(empty_dir), "frameworks", "--format", "markdown"],
    )
    assert cli.main() == 0
    md_out = capsys.readouterr().out
    assert md_out == render_full_coverage_matrix_markdown(rows)
    assert "| Framework | Language | Source | Kind | Auth | Manifest Packages |" in md_out

    monkeypatch.setattr(
        sys,
        "argv",
        ["arch-indexer", "query", str(empty_dir), "frameworks", "--format", "text"],
    )
    assert cli.main() == 0
    text_out = capsys.readouterr().out
    assert "fastapi\tpython\tplugin\thttp\t" in text_out


def test_drizzle_mikro_orm_objection_boundary_rules() -> None:
    rules_by_id = {r.id: r for r in load_builtin_boundary_rules()}
    expected_tokens: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
        "builtin:npm.drizzle_orm": (
            ("drizzle-orm.drizzle", "drizzle-orm/pg-core.pgTable", "drizzle-orm/mysql-core"),
            ("drizzle", "drizzle.client", "acme.drizzle_helper.query"),
        ),
        "builtin:npm.mikro_orm": (
            ("@mikro-orm/core.MikroORM", "@mikro-orm/postgresql", "@mikro-orm/sqlite.SqliteDriver"),
            ("mikro-orm.MikroORM", "@mikro-orm-helper/core", "acme.mikro_orm_helper.find"),
        ),
        "builtin:npm.objection": (
            ("objection.Model", "objection.snakeCaseMappers"),
            ("objection-helper.Model", "acme.objection_helper.query"),
        ),
    }
    for rid, (positives, negatives) in expected_tokens.items():
        assert rid in rules_by_id, f"Missing boundary rule {rid}"
        rule = rules_by_id[rid]
        assert rule.kind == "data_store"
        assert rule.boundary_kind == "sql"
        assert rule.ecosystems == ("npm",)
        for pos in positives:
            assert match_boundary_rule(rule, pos, ecosystem="npm"), (
                f"{rid} failed positive token {pos!r}"
            )
        for neg in negatives:
            assert not match_boundary_rule(rule, neg, ecosystem="npm"), (
                f"{rid} matched negative token {neg!r}"
            )
