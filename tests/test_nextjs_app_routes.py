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


def test_nextjs_app_router_nested_app_segment_anchors_on_root(tmp_path: Path) -> None:
    (tmp_path / "next.config.js").write_text("module.exports = {};\n")
    nested = tmp_path / "app" / "(dash)" / "app" / "settings"
    nested.mkdir(parents=True)
    (nested / "route.ts").write_text("export function GET() { return null; }\n")
    api_app = tmp_path / "app" / "api" / "app"
    api_app.mkdir(parents=True)
    (api_app / "route.ts").write_text("export function POST() { return null; }\n")
    pages_nested = tmp_path / "pages" / "api" / "pages" / "api"
    pages_nested.mkdir(parents=True)
    (pages_nested / "x.ts").write_text("export default function handler() {}\n")

    pairs = {(r["method"], r["route_or_trigger"]) for r in _index_nextjs_files(tmp_path)}

    assert pairs == {
        ("GET", "/app/settings"),
        ("POST", "/api/app"),
        ("ANY", "/api/pages/api/x"),
    }


def test_nextjs_app_router_destructured_handler_exports(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    route_dir = tmp_path / "app" / "api" / "auth" / "[...nextauth]"
    route_dir.mkdir(parents=True)
    (route_dir / "route.ts").write_text(
        "import { handlers } from '@/auth';\nexport const { GET, POST } = handlers;\n"
    )
    other = tmp_path / "app" / "api" / "items"
    other.mkdir(parents=True)
    (other / "route.ts").write_text(
        "const h = { get: () => null, misc: 1 };\nexport const { get: GET, misc } = h;\n"
    )

    pairs = {
        (r["method"], r["route_or_trigger"], r["symbol_fqname"])
        for r in _index_nextjs_files(tmp_path)
    }

    assert pairs == {
        ("GET", "/api/auth/{nextauth}", "app.api.auth.[...nextauth].route.GET"),
        ("POST", "/api/auth/{nextauth}", "app.api.auth.[...nextauth].route.POST"),
        ("GET", "/api/items", "app.api.items.route.GET"),
    }


def test_nextjs_app_router_private_folders_not_routed(tmp_path: Path) -> None:
    (tmp_path / "next.config.mjs").write_text("export default {};\n")
    private = tmp_path / "app" / "_lib"
    private.mkdir(parents=True)
    (private / "route.ts").write_text("export function GET() { return null; }\n")
    nested_private = tmp_path / "app" / "api" / "_internal" / "jobs"
    nested_private.mkdir(parents=True)
    (nested_private / "route.ts").write_text("export function POST() { return null; }\n")
    public = tmp_path / "app" / "api" / "health"
    public.mkdir(parents=True)
    (public / "route.ts").write_text("export function GET() { return null; }\n")

    pairs = {(r["method"], r["route_or_trigger"]) for r in _index_nextjs_files(tmp_path)}

    assert pairs == {("GET", "/api/health")}


def test_nextjs_routes_resolve_relative_to_nested_project_root(tmp_path: Path) -> None:
    web = tmp_path / "apps" / "app"
    (web / "app" / "api" / "users").mkdir(parents=True)
    (web / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    (web / "app" / "api" / "users" / "route.ts").write_text(
        "export function GET() { return null; }\n"
    )
    nested_src = tmp_path / "app" / "src" / "app" / "api" / "x"
    nested_src.mkdir(parents=True)
    (tmp_path / "app" / "next.config.js").write_text("module.exports = {};\n")
    (nested_src / "route.ts").write_text("export function POST() { return null; }\n")
    pages_api = tmp_path / "pages" / "web" / "pages" / "api"
    pages_api.mkdir(parents=True)
    (tmp_path / "pages" / "web" / "next.config.mjs").write_text("export default {};\n")
    (pages_api / "ping.ts").write_text("export default function ping() {}\n")
    stray = tmp_path / "apps" / "app" / "lib" / "app" / "api" / "y"
    stray.mkdir(parents=True)
    (stray / "route.ts").write_text("export function GET() { return null; }\n")

    pairs = {(r["method"], r["route_or_trigger"]) for r in _index_nextjs_files(tmp_path)}

    assert pairs == {
        ("GET", "/api/users"),
        ("POST", "/api/x"),
        ("ANY", "/api/ping"),
    }


def test_nextjs_private_folder_rule_skips_app_pages_but_not_pages_api(tmp_path: Path) -> None:
    (tmp_path / "next.config.js").write_text("module.exports = {};\n")
    (tmp_path / "app" / "_components" / "card").mkdir(parents=True)
    (tmp_path / "app" / "_components" / "card" / "page.tsx").write_text(
        "export default function Card() { return null; }\n"
    )
    (tmp_path / "app" / "about").mkdir(parents=True)
    (tmp_path / "app" / "about" / "page.tsx").write_text(
        "export default function About() { return null; }\n"
    )
    (tmp_path / "pages" / "api").mkdir(parents=True)
    (tmp_path / "pages" / "api" / "_health.ts").write_text("export default function health() {}\n")

    files = sorted(p for p in tmp_path.rglob("*") if p.is_file() and p.suffix in {".ts", ".tsx"})
    unit = IndexUnit(
        unit_id="ts:next-private",
        name="next-private",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    eps = TypeScriptPlugin().index_unit_tier2(unit, {}).entrypoints

    assert {e["route_or_trigger"] for e in eps if e["kind"] == "spa_route"} == {"/about"}
    assert {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"} == {
        ("ANY", "/api/_health")
    }
