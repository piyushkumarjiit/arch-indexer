# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for SPA frontend entrypoint roots (React Router, Next.js, render roots)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore


def test_ts_spa_render_root_and_react_router_entrypoints(tmp_path: Path) -> None:
    (tmp_path / "src" / "api").mkdir(parents=True)
    (tmp_path / "src" / "pages").mkdir(parents=True)
    (tmp_path / "src" / "api" / "http.ts").write_text(
        "export function apiRequest(url: string) { return fetch(url); }\n"
    )
    (tmp_path / "src" / "pages" / "DashboardPage.tsx").write_text(
        "import { apiRequest } from '../api/http';\n"
        "export function DashboardPage() { return apiRequest('/api/v1/stats'); }\n"
    )
    (tmp_path / "src" / "App.tsx").write_text(
        "import { DashboardPage } from './pages/DashboardPage';\n"
        "export default function App() {\n"
        '  return <Routes><Route path="/dashboard" element={<DashboardPage />} /></Routes>;\n'
        "}\n"
    )
    (tmp_path / "src" / "main.tsx").write_text(
        "import { StrictMode } from 'react';\n"
        "import { createRoot } from 'react-dom/client';\n"
        "import App from './App';\n"
        "createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);\n"
    )
    (tmp_path / "src" / "App.test.tsx").write_text(
        "import { createRoot } from 'react-dom/client';\n"
        "import App from './App';\n"
        "createRoot(document.body).render(<App />);\n"
    )

    files = sorted(p for p in (tmp_path / "src").rglob("*") if p.is_file())
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:root",
        name="root",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})

    ui_roots = [ep for ep in res.entrypoints if ep["kind"] == "ui_root"]
    spa_routes = [ep for ep in res.entrypoints if ep["kind"] == "spa_route"]
    assert any(
        ep["symbol_fqname"] == "src.App.App" and ep["file_path"] == "src/main.tsx"
        for ep in ui_roots
    )
    assert not any(ep["file_path"] == "src/App.test.tsx" for ep in ui_roots)
    assert any(
        ep["route_or_trigger"] == "/dashboard"
        and ep["symbol_fqname"] == "src.pages.DashboardPage.DashboardPage"
        for ep in spa_routes
    )

    # Verify reverse reachability from apiRequest reaches the SPA entrypoints.
    cache = tmp_path / ".cache"
    store = IndexStore(cache / "repos" / get_repo_cache_id(tmp_path) / "index.db")
    store.insert_files(res.files)
    store.insert_symbols(res.symbols)
    store.insert_entrypoints(res.entrypoints)
    store.replace_call_edges(
        [
            {
                "caller_fqname": "src.App.App",
                "callee_fqname": "src.pages.DashboardPage.DashboardPage",
                "file_path": "src/App.tsx",
                "line": 3,
                "edge_kind": "call",
            },
            {
                "caller_fqname": "src.pages.DashboardPage.DashboardPage",
                "callee_fqname": "src.api.http.apiRequest",
                "file_path": "src/pages/DashboardPage.tsx",
                "line": 2,
                "edge_kind": "call",
            },
        ]
    )
    reach = query_reach(store.conn, "src.api.http.apiRequest")
    store.close()
    assert reach["count"] >= 1
    assert any(c["entrypoint"]["kind"] in ("ui_root", "spa_route") for c in reach["chains"])


def test_ts_nextjs_pages_and_app_router_entrypoints(tmp_path: Path) -> None:
    (tmp_path / "pages" / "users").mkdir(parents=True)
    (tmp_path / "pages" / "api").mkdir(parents=True)
    (tmp_path / "app" / "(auth)" / "login").mkdir(parents=True)
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "14.2.0"}}')

    (tmp_path / "pages" / "index.tsx").write_text(
        "export default function HomePage() { return null; }\n"
    )
    (tmp_path / "pages" / "users" / "[id].tsx").write_text(
        "function UserDetail() { return null; }\nexport default UserDetail;\n"
    )
    (tmp_path / "pages" / "_app.tsx").write_text(
        "export default function MyApp() { return null; }\n"
    )
    (tmp_path / "pages" / "api" / "health.ts").write_text("export default function handler() {}\n")
    (tmp_path / "app" / "(auth)" / "login" / "page.tsx").write_text(
        "export default function LoginPage() { return null; }\n"
    )

    files = sorted(p for p in tmp_path.rglob("*") if p.is_file())
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:next",
        name="next",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    spa_routes = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "spa_route"}

    assert "/" in spa_routes
    assert spa_routes["/"]["symbol_fqname"] == "pages.HomePage"
    assert "/users/[id]" in spa_routes
    assert spa_routes["/users/[id]"]["symbol_fqname"] == "pages.users.[id].UserDetail"
    assert "/login" in spa_routes
    assert spa_routes["/login"]["symbol_fqname"] == "app.(auth).login.page.LoginPage"
    assert "/_app" not in spa_routes
    assert "/api/health" not in spa_routes


def test_ts_react_router_skips_unresolved_external_components(tmp_path: Path) -> None:
    (tmp_path / "src" / "pages").mkdir(parents=True)
    (tmp_path / "src" / "pages" / "DashboardPage.tsx").write_text(
        "export function DashboardPage() { return null; }\n"
    )
    (tmp_path / "src" / "App.tsx").write_text(
        "import { Navigate, Route, Routes } from 'react-router-dom';\n"
        "import { DashboardPage } from './pages/DashboardPage';\n"
        "export default function App() {\n"
        "  return (\n"
        "    <Routes>\n"
        '      <Route path="/dashboard" element={<DashboardPage />} />\n'
        '      <Route path="*" element={<Navigate to="/dashboard" replace />} />\n'
        "    </Routes>\n"
        "  );\n"
        "}\n"
    )

    files = sorted(p for p in (tmp_path / "src").rglob("*") if p.is_file())
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:router",
        name="router",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    spa_routes = [ep for ep in res.entrypoints if ep["kind"] == "spa_route"]
    assert [ep["route_or_trigger"] for ep in spa_routes] == ["/dashboard"]
    assert spa_routes[0]["symbol_fqname"] == "src.pages.DashboardPage.DashboardPage"


def test_ts_non_nextjs_pages_dir_not_emitted_as_spa_routes(tmp_path: Path) -> None:
    (tmp_path / "src" / "pages").mkdir(parents=True)
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "18.2.0", "react-router-dom": "6.22.0"}}'
    )
    (tmp_path / "src" / "pages" / "DashboardPage.tsx").write_text(
        "export default function DashboardPage() { return null; }\n"
    )
    (tmp_path / "src" / "App.tsx").write_text(
        "import { Route, Routes } from 'react-router-dom';\n"
        "import DashboardPage from './pages/DashboardPage';\n"
        "export default function App() {\n"
        '  return <Routes><Route path="/dashboard" element={<DashboardPage />} /></Routes>;\n'
        "}\n"
    )

    files = sorted(p for p in (tmp_path / "src").rglob("*") if p.is_file())
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:spa",
        name="spa",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    spa_routes = [ep for ep in res.entrypoints if ep["kind"] == "spa_route"]
    assert [ep["route_or_trigger"] for ep in spa_routes] == ["/dashboard"]
    assert spa_routes[0]["symbol_fqname"] == "src.pages.DashboardPage.DashboardPage"


def test_ts_suspense_fallback_attr_ignored_in_routes_and_ui_roots(tmp_path: Path) -> None:
    (tmp_path / "src" / "pages").mkdir(parents=True)
    (tmp_path / "src" / "components").mkdir(parents=True)
    (tmp_path / "src" / "components" / "Spinner.tsx").write_text(
        "export function Spinner() { return null; }\n"
    )
    (tmp_path / "src" / "pages" / "DashboardPage.tsx").write_text(
        "export function DashboardPage() { return null; }\n"
    )
    (tmp_path / "src" / "App.tsx").write_text(
        "import { Suspense } from 'react';\n"
        "import { Route, Routes } from 'react-router-dom';\n"
        "import { Spinner } from './components/Spinner';\n"
        "import { DashboardPage } from './pages/DashboardPage';\n"
        "export default function App() {\n"
        "  return (\n"
        "    <Routes>\n"
        '      <Route path="/dashboard" element={<Suspense fallback={<Spinner />}>'
        "<DashboardPage /></Suspense>} />\n"
        "    </Routes>\n"
        "  );\n"
        "}\n"
    )
    (tmp_path / "src" / "main.tsx").write_text(
        "import { Suspense } from 'react';\n"
        "import { createRoot } from 'react-dom/client';\n"
        "import { Spinner } from './components/Spinner';\n"
        "import App from './App';\n"
        "createRoot(document.getElementById('root')!).render(\n"
        "  <Suspense fallback={<Spinner />}><App /></Suspense>\n"
        ");\n"
    )

    files = sorted(p for p in (tmp_path / "src").rglob("*") if p.is_file())
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:suspense",
        name="suspense",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    spa_routes = [ep for ep in res.entrypoints if ep["kind"] == "spa_route"]
    ui_roots = [ep for ep in res.entrypoints if ep["kind"] == "ui_root"]
    assert [ep["symbol_fqname"] for ep in spa_routes] == ["src.pages.DashboardPage.DashboardPage"]
    assert [ep["symbol_fqname"] for ep in ui_roots] == ["src.App.App"]
