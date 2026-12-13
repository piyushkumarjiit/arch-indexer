# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Next.js App Router API routes and Pages API routes."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_nextjs_files(tmp_path: Path) -> list[dict]:
    files = sorted(
        p for p in tmp_path.rglob("*") if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx"}
    )
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:next-api",
        name="next-api",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def test_nextjs_app_router_dynamic_route_exports(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    route_dir = tmp_path / "src" / "app" / "api" / "users" / "[id]"
    route_dir.mkdir(parents=True)
    (route_dir / "route.ts").write_text(
        "export async function GET(_req: Request) {\n"
        "  return new Response('ok');\n"
        "}\n"
        "export const POST = async (_req: Request) => {\n"
        "  return new Response('created');\n"
        "};\n"
        "function removeUser(_req: Request) {\n"
        "  return new Response('deleted');\n"
        "}\n"
        "export { removeUser as DELETE };\n"
        "export function helper() {\n"
        "  return 42;\n"
        "}\n"
    )

    routes = _index_nextjs_files(tmp_path)
    by_method = {r["method"]: r for r in routes}

    assert set(by_method) == {"GET", "POST", "DELETE"}
    assert by_method["GET"]["route_or_trigger"] == "/api/users/{id}"
    assert by_method["GET"]["symbol_fqname"] == "src.app.api.users.[id].route.GET"
    assert by_method["POST"]["route_or_trigger"] == "/api/users/{id}"
    assert by_method["POST"]["symbol_fqname"] == "src.app.api.users.[id].route.POST"
    assert by_method["DELETE"]["route_or_trigger"] == "/api/users/{id}"
    assert by_method["DELETE"]["symbol_fqname"] == "src.app.api.users.[id].route.removeUser"


def test_nextjs_app_router_groups_slots_and_catchall(tmp_path: Path) -> None:
    (tmp_path / "next.config.ts").write_text("export default {};\n")
    auth_dir = tmp_path / "src" / "app" / "(auth)" / "session"
    auth_dir.mkdir(parents=True)
    (auth_dir / "route.ts").write_text("export function GET() { return null; }\n")

    slot_dir = tmp_path / "src" / "app" / "@modal" / "preview"
    slot_dir.mkdir(parents=True)
    (slot_dir / "route.ts").write_text("export function GET() { return null; }\n")

    catchall_dir = tmp_path / "app" / "docs" / "[...slug]"
    catchall_dir.mkdir(parents=True)
    (catchall_dir / "route.js").write_text("export async function GET() { return null; }\n")

    opt_catchall_dir = tmp_path / "app" / "shop" / "[[...slug]]"
    opt_catchall_dir.mkdir(parents=True)
    (opt_catchall_dir / "route.ts").write_text("export async function PATCH() { return null; }\n")

    root_dir = tmp_path / "app"
    (root_dir / "route.ts").write_text("export function HEAD() { return null; }\n")

    routes = _index_nextjs_files(tmp_path)
    pairs = {(r["method"], r["route_or_trigger"]) for r in routes}

    assert pairs == {
        ("GET", "/session"),
        ("GET", "/preview"),
        ("GET", "/docs/{slug}"),
        ("PATCH", "/shop/{slug}"),
        ("HEAD", "/"),
    }


def test_nextjs_pages_api_default_export(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "14.2.0"}}')
    api_dir = tmp_path / "pages" / "api" / "users"
    api_dir.mkdir(parents=True)
    (api_dir / "index.ts").write_text("export default function listUsers() {}\n")
    (api_dir / "[id].js").write_text("export default function getUser() {}\n")

    routes = _index_nextjs_files(tmp_path)
    pairs = {(r["method"], r["route_or_trigger"], r["symbol_fqname"]) for r in routes}

    assert ("ANY", "/api/users", "pages.api.users.listUsers") in pairs
    assert ("ANY", "/api/users/{id}", "pages.api.users.[id].getUser") in pairs


def test_non_nextjs_route_file_and_non_http_exports_ignored(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "18.3.0"}}')
    route_dir = tmp_path / "src" / "app" / "api" / "health"
    route_dir.mkdir(parents=True)
    (route_dir / "route.ts").write_text(
        "export async function GET() { return null; }\nexport function helper() { return null; }\n"
    )

    assert _index_nextjs_files(tmp_path) == []
