# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for Step 2c strict handler-file attribution and <5-route diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.graph import build_graph
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.store import IndexStore


def _index_ts(tmp_path: Path) -> list[dict]:
    files = sorted(
        p for p in tmp_path.rglob("*") if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx"}
    )
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:app",
        name="app",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def _index_py(tmp_path: Path) -> list[dict]:
    files = sorted(p for p in tmp_path.rglob("*.py") if p.is_file())
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="py:app",
        name="app",
        language="python",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def _seed_store(
    tmp_path: Path,
    *,
    files: list[dict[str, str]],
    entrypoints: list[dict[str, object]],
) -> IndexStore:
    store = IndexStore(tmp_path / "index.db")
    store.insert_files(
        [
            {
                "path": f["path"],
                "language": f["language"],
                "module": f.get("module", "app"),
                "tier": "tree-sitter",
                "sha256": "deadbeef",
                "line_count": 10,
                "unit_id": f.get("unit_id"),
                "ecosystem": f.get("ecosystem"),
            }
            for f in files
        ]
    )
    store.insert_entrypoints(entrypoints)
    return store


def test_nextjs_app_router_wrapped_handlers_attribute_handler_symbol_and_route_file(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "axiom.ts").write_text(
        "export function withAxiom(fn: any, _opts?: any) { return fn; }\n"
        "export function withErrorCapture(fn: any) { return fn; }\n"
    )
    (tmp_path / "src" / "app").mkdir(parents=True)
    (tmp_path / "src" / "app" / "layout.tsx").write_text(
        "export default function RootLayout({ children }: any) { return children; }\n"
    )
    route_dir = tmp_path / "src" / "app" / "api" / "items"
    route_dir.mkdir(parents=True)
    (route_dir / "route.ts").write_text(
        "import { withAxiom, withErrorCapture } from '@/lib/axiom';\n"
        "\n"
        "async function getHandler(_req: Request) {\n"
        "  return new Response('ok');\n"
        "}\n"
        "\n"
        "async function postHandler(_req: Request) {\n"
        "  return new Response('created');\n"
        "}\n"
        "\n"
        "export const GET = withAxiom(getHandler, { name: '/api/items' });\n"
        "export const POST = withAxiom(withErrorCapture(postHandler), { name: '/api/items' });\n"
    )

    routes = _index_ts(tmp_path)
    by_method = {r["method"]: r for r in routes}

    assert set(by_method) == {"GET", "POST"}
    assert by_method["GET"]["file_path"] == "src/app/api/items/route.ts"
    assert by_method["GET"]["symbol_fqname"] == "src.app.api.items.route.getHandler"
    assert by_method["GET"]["line"] == 3
    assert by_method["POST"]["file_path"] == "src/app/api/items/route.ts"
    assert by_method["POST"]["symbol_fqname"] == "src.app.api.items.route.postHandler"
    assert by_method["POST"]["line"] == 7


def test_nextjs_pages_api_wrapped_default_export_attributes_handler(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "14.2.0"}}')
    api_dir = tmp_path / "pages" / "api"
    api_dir.mkdir(parents=True)
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "auth.ts").write_text("export function withAuth(fn: any) { return fn; }\n")
    (api_dir / "users.ts").write_text(
        "import { withAuth } from '../../lib/auth';\n"
        "\n"
        "async function usersHandler(_req: any, res: any) {\n"
        "  res.status(200).json([]);\n"
        "}\n"
        "\n"
        "export default withAuth(usersHandler);\n"
    )

    routes = _index_ts(tmp_path)
    assert len(routes) == 1
    assert routes[0]["route_or_trigger"] == "/api/users"
    assert routes[0]["file_path"] == "pages/api/users.ts"
    assert routes[0]["symbol_fqname"] == "pages.api.users.usersHandler"
    assert routes[0]["line"] == 3


def test_drf_viewset_router_attributes_defining_view_file_across_reexports(
    tmp_path: Path,
) -> None:
    views_dir = tmp_path / "shop" / "views"
    views_dir.mkdir(parents=True)
    (tmp_path / "shop" / "__init__.py").write_text("")
    (views_dir / "__init__.py").write_text(
        "from .items import ItemViewSet\nfrom .orders import *\n"
    )
    (views_dir / "items.py").write_text(
        "from rest_framework import viewsets\n"
        "\n"
        "class ItemViewSet(viewsets.ModelViewSet):\n"
        "    pass\n"
    )
    (views_dir / "orders.py").write_text(
        "from rest_framework import viewsets\n"
        "\n"
        "class OrderViewSet(viewsets.ReadOnlyModelViewSet):\n"
        "    pass\n"
    )
    (tmp_path / "shop" / "urls.py").write_text(
        "from django.urls import include, path\n"
        "from rest_framework.routers import DefaultRouter\n"
        "from .views import ItemViewSet, OrderViewSet\n"
        "\n"
        "router = DefaultRouter()\n"
        "router.register(r'items', ItemViewSet, basename='items')\n"
        "router.register(r'orders', OrderViewSet, basename='orders')\n"
        "urlpatterns = [path('api/', include(router.urls))]\n"
    )

    routes = _index_py(tmp_path)
    item_routes = [r for r in routes if r["route_or_trigger"] == "/api/items/"]
    order_routes = [r for r in routes if r["route_or_trigger"] == "/api/orders/"]

    assert item_routes
    assert all(r["file_path"] == "shop/views/items.py" for r in item_routes)
    assert all(r["symbol_fqname"] == "shop.views.items.ItemViewSet" for r in item_routes)
    assert order_routes
    assert all(r["file_path"] == "shop/views/orders.py" for r in order_routes)
    assert all(r["symbol_fqname"] == "shop.views.orders.OrderViewSet" for r in order_routes)


def test_drf_function_view_urlpatterns_attributes_defining_view_file(tmp_path: Path) -> None:
    views_dir = tmp_path / "shop" / "views"
    views_dir.mkdir(parents=True)
    (tmp_path / "shop" / "__init__.py").write_text("")
    (views_dir / "__init__.py").write_text("from .health import *\n")
    (views_dir / "health.py").write_text(
        "from rest_framework.decorators import api_view\n"
        "\n"
        "@api_view(['GET'])\n"
        "def health_check(request):\n"
        "    return None\n"
    )
    (tmp_path / "shop" / "urls.py").write_text(
        "from django.urls import path\n"
        "from . import views\n"
        "\n"
        "urlpatterns = [path('health/', views.health_check)]\n"
    )

    routes = _index_py(tmp_path)
    assert len(routes) == 1
    assert routes[0]["route_or_trigger"] == "/health/"
    assert routes[0]["file_path"] == "shop/views/health.py"
    assert routes[0]["symbol_fqname"] == "shop.views.health.health_check"
    assert routes[0]["line"] == 4


def test_under_5_routes_diagnostic_quiet_for_small_app_and_fires_with_evidence(
    tmp_path: Path,
) -> None:
    small = tmp_path / "small"
    small.mkdir()
    (small / "package.json").write_text(
        json.dumps({"name": "small", "dependencies": {"next": "15.0.0"}}),
        encoding="utf-8",
    )
    (small / "app" / "api" / "a").mkdir(parents=True)
    (small / "app" / "api" / "b").mkdir(parents=True)
    (small / "app" / "api" / "a" / "route.ts").write_text(
        "export async function GET() { return new Response('a'); }\n",
        encoding="utf-8",
    )
    (small / "app" / "api" / "b" / "route.ts").write_text(
        "export async function GET() { return new Response('b'); }\n",
        encoding="utf-8",
    )

    small_store = _seed_store(
        small,
        files=[
            {
                "path": "app/api/a/route.ts",
                "language": "typescript",
                "unit_id": "ts:small",
                "ecosystem": "npm",
            },
            {
                "path": "app/api/b/route.ts",
                "language": "typescript",
                "unit_id": "ts:small",
                "ecosystem": "npm",
            },
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET",
                "method": "GET",
                "route_or_trigger": "/api/a",
                "file_path": "app/api/a/route.ts",
                "line": 1,
                "symbol_fqname": "app.api.a.route.GET",
            },
            {
                "kind": "http",
                "name": "GET",
                "method": "GET",
                "route_or_trigger": "/api/b",
                "file_path": "app/api/b/route.ts",
                "line": 1,
                "symbol_fqname": "app.api.b.route.GET",
            },
        ],
    )
    try:
        small_graph = build_graph(small_store, small, evaluate_rules=False)
    finally:
        small_store.close()

    assert small_graph["coverage_diagnostics"] == []

    missed = tmp_path / "missed"
    missed.mkdir()
    (missed / "package.json").write_text(
        json.dumps({"name": "missed", "dependencies": {"next": "15.0.0"}}),
        encoding="utf-8",
    )
    for seg in ("a", "b", "c"):
        d = missed / "app" / "api" / seg
        d.mkdir(parents=True)
        (d / "route.ts").write_text(
            "export async function GET() { return new Response('ok'); }\n",
            encoding="utf-8",
        )

    missed_store = _seed_store(
        missed,
        files=[
            {
                "path": f"app/api/{seg}/route.ts",
                "language": "typescript",
                "unit_id": "ts:missed",
                "ecosystem": "npm",
            }
            for seg in ("a", "b", "c")
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET",
                "method": "GET",
                "route_or_trigger": "/api/a",
                "file_path": "app/api/a/route.ts",
                "line": 1,
                "symbol_fqname": "app.api.a.route.GET",
            },
            {
                "kind": "http",
                "name": "GET",
                "method": "GET",
                "route_or_trigger": "/api/b",
                "file_path": "app/api/b/route.ts",
                "line": 1,
                "symbol_fqname": "app.api.b.route.GET",
            },
        ],
    )
    try:
        missed_graph = build_graph(missed_store, missed, evaluate_rules=False)
    finally:
        missed_store.close()

    diags = missed_graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["framework"] == "nextjs"
    assert diags[0]["route_count"] == 2


def test_nextjs_wrapped_handlers_preserve_auth_and_skip_non_callable_args(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "auth.ts").write_text(
        "export function withAuth(fn: any) {\n"
        "  return async (req: any, res?: any) => {\n"
        "    if (!req.headers?.authorization) {\n"
        "      return new Response('Unauthorized', { status: 401 });\n"
        "    }\n"
        "    return fn(req, res);\n"
        "  };\n"
        "}\n"
        "export function withValidation(_opts: any, fn: any) {\n"
        "  return fn;\n"
        "}\n"
    )
    app_dir = tmp_path / "app" / "api" / "items"
    app_dir.mkdir(parents=True)
    (app_dir / "route.ts").write_text(
        "import { withAuth, withValidation } from '../../../lib/auth';\n"
        "\n"
        "const opts = { strict: true };\n"
        "const cfg = opts;\n"
        "const schema = makeSchema({ name: 'item' });\n"
        "\n"
        "async function getHandler(_req: Request) {\n"
        "  return new Response('ok');\n"
        "}\n"
        "\n"
        "async function postHandler(_req: Request) {\n"
        "  return new Response('created');\n"
        "}\n"
        "\n"
        "async function putHandler(_req: Request) {\n"
        "  return new Response('updated');\n"
        "}\n"
        "\n"
        "export const GET = withAuth(getHandler);\n"
        "export const POST = withValidation(schema, postHandler);\n"
        "export const PUT = withValidation(cfg, putHandler);\n"
    )
    pages_dir = tmp_path / "pages" / "api"
    pages_dir.mkdir(parents=True)
    (pages_dir / "users.ts").write_text(
        "import { withAuth } from '../../lib/auth';\n"
        "\n"
        "async function usersHandler(_req: any, res: any) {\n"
        "  res.status(200).json([]);\n"
        "}\n"
        "\n"
        "export default withAuth(usersHandler);\n"
    )
    (pages_dir / "anon.ts").write_text(
        "export default async function (req: any, res: any) {\n"
        "  if (!req.headers?.authorization) {\n"
        "    return res.status(401).json({ error: 'unauthorized' });\n"
        "  }\n"
        "  return res.status(200).json({ ok: true });\n"
        "}\n"
    )

    routes = _index_ts(tmp_path)
    by_key = {(r["route_or_trigger"], r["method"]): r for r in routes}

    assert by_key[("/api/items", "GET")]["symbol_fqname"] == "app.api.items.route.getHandler"
    assert by_key[("/api/items", "GET")]["auth_status"] == "protected"
    assert by_key[("/api/items", "POST")]["symbol_fqname"] == "app.api.items.route.postHandler"
    assert by_key[("/api/items", "PUT")]["symbol_fqname"] == "app.api.items.route.putHandler"
    assert by_key[("/api/users", "ANY")]["symbol_fqname"] == "pages.api.users.usersHandler"
    assert by_key[("/api/users", "ANY")]["auth_status"] == "protected"
    assert by_key[("/api/anon", "ANY")]["auth_status"] == "protected"


def test_under_5_routes_ignores_non_route_get_calls(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "small", "dependencies": {"next": "15.0.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "app" / "api" / "a").mkdir(parents=True)
    (tmp_path / "app" / "api" / "b").mkdir(parents=True)
    (tmp_path / "app" / "api" / "a" / "route.ts").write_text(
        "export async function GET(req: Request) {\n"
        "  const auth = req.headers.get('authorization');\n"
        "  return new Response(auth || 'a');\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api" / "b" / "route.ts").write_text(
        "export async function GET() { return new Response('b'); }\n",
        encoding="utf-8",
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "app/api/a/route.ts",
                "language": "typescript",
                "unit_id": "ts:small",
                "ecosystem": "npm",
            },
            {
                "path": "app/api/b/route.ts",
                "language": "typescript",
                "unit_id": "ts:small",
                "ecosystem": "npm",
            },
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET",
                "method": "GET",
                "route_or_trigger": "/api/a",
                "file_path": "app/api/a/route.ts",
                "line": 1,
                "symbol_fqname": "app.api.a.route.GET",
            },
            {
                "kind": "http",
                "name": "GET",
                "method": "GET",
                "route_or_trigger": "/api/b",
                "file_path": "app/api/b/route.ts",
                "line": 1,
                "symbol_fqname": "app.api.b.route.GET",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []


def test_drf_package_prefix_explicit_reexport_attributes_view_file(tmp_path: Path) -> None:
    views_dir = tmp_path / "shop" / "views"
    views_dir.mkdir(parents=True)
    (tmp_path / "shop" / "__init__.py").write_text("")
    (views_dir / "__init__.py").write_text("from .items import ItemViewSet\n")
    (views_dir / "items.py").write_text(
        "from rest_framework import viewsets\n"
        "\n"
        "class ItemViewSet(viewsets.ModelViewSet):\n"
        "    pass\n"
    )
    (tmp_path / "shop" / "urls.py").write_text(
        "from django.urls import include, path\n"
        "from rest_framework.routers import DefaultRouter\n"
        "from backend.shop.views import ItemViewSet\n"
        "\n"
        "router = DefaultRouter()\n"
        "router.register(r'items', ItemViewSet, basename='items')\n"
        "urlpatterns = [path('api/', include(router.urls))]\n"
    )

    routes = _index_py(tmp_path)
    item_routes = [r for r in routes if r["route_or_trigger"] == "/api/items/"]

    assert item_routes
    assert all(r["file_path"] == "shop/views/items.py" for r in item_routes)
    assert all(r["symbol_fqname"] == "shop.views.items.ItemViewSet" for r in item_routes)


def test_nextjs_anonymous_default_export_pages_do_not_emit_spa_routes(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.0.0"}}')
    for rel, code in [
        (
            "src/app/login/page.tsx",
            "export default async function () {\n  return <div />;\n}\n",
        ),
        (
            "src/app/arrow/page.tsx",
            "export default () => <div />;\n",
        ),
        (
            "src/app/wrapped-anon/page.tsx",
            "const memo = (fn: any) => fn;\nexport default memo(() => <div />);\n",
        ),
        (
            "src/app/named/page.tsx",
            "export default function NamedPage() {\n  return <div />;\n}\n",
        ),
        (
            "pages/api/anon.ts",
            "export default async function (_req: any, res: any) {\n"
            "  return res.status(200).json({ ok: true });\n"
            "}\n",
        ),
    ]:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code)

    files = sorted(
        p for p in tmp_path.rglob("*") if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx"}
    )
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:app",
        name="app",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    spa_routes = [ep for ep in res.entrypoints if ep["kind"] == "spa_route"]
    http_routes = [ep for ep in res.entrypoints if ep["kind"] == "http"]

    assert [ep["route_or_trigger"] for ep in spa_routes] == ["/named"]
    assert spa_routes[0]["symbol_fqname"] == "src.app.named.page.NamedPage"
    assert [ep["route_or_trigger"] for ep in http_routes] == ["/api/anon"]
