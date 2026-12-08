# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for FastAPI constant route resolution and TypeScript barrel re-exports (PR 4)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.checks.arch import check_arch
from arch_indexer.cli import main
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def test_fastapi_same_module_and_imported_constant_routes(tmp_path: Path) -> None:
    """FastAPI route decorators resolve same-module and imported string constants."""
    api_dir = tmp_path / "api"
    routers_dir = api_dir / "routers"
    routers_dir.mkdir(parents=True)
    (api_dir / "__init__.py").write_text("", encoding="utf-8")
    (routers_dir / "__init__.py").write_text("", encoding="utf-8")

    constants_py = api_dir / "constants.py"
    constants_py.write_text(
        'SHARED_SEARCH_ROUTE = "/cases/{case_id}/search"\nPING_ROUTE: str = "/ping"\n',
        encoding="utf-8",
    )

    qa_py = routers_dir / "qa.py"
    qa_py.write_text(
        """\
from fastapi import APIRouter

router = APIRouter()
QA_ROUTE = "/cases/{case_id}/qa"


@router.post(QA_ROUTE)
def qa_case(case_id: str) -> dict:
    return {"case_id": case_id}
""",
        encoding="utf-8",
    )

    assets_py = routers_dir / "assets.py"
    assets_py.write_text(
        """\
from fastapi import APIRouter

router = APIRouter()
ASSET_UPLOAD_ROUTE: str = "/cases/{case_id}/assets"


@router.post(path=ASSET_UPLOAD_ROUTE)
def upload_asset(case_id: str) -> dict:
    return {"case_id": case_id}
""",
        encoding="utf-8",
    )

    search_py = routers_dir / "search.py"
    search_py.write_text(
        """\
from fastapi import APIRouter
from api import constants
from api.constants import PING_ROUTE

router = APIRouter()


@router.post(constants.SHARED_SEARCH_ROUTE)
def search_case(case_id: str) -> dict:
    return {"case_id": case_id}


@router.get(PING_ROUTE)
def ping() -> dict:
    return {"ok": True}
""",
        encoding="utf-8",
    )

    main_py = api_dir / "main.py"
    main_py.write_text(
        """\
from fastapi import FastAPI
from api.routers import assets, qa, search

app = FastAPI()
app.include_router(qa.router)
app.include_router(assets.router)
app.include_router(search.router)
""",
        encoding="utf-8",
    )

    files = sorted(
        [
            api_dir / "__init__.py",
            routers_dir / "__init__.py",
            constants_py,
            qa_py,
            assets_py,
            search_py,
            main_py,
        ]
    )
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit)

    routes = {(e["method"], e["route_or_trigger"], e["name"]) for e in res.entrypoints}
    assert ("POST", "/cases/{case_id}/qa", "qa_case") in routes
    assert ("POST", "/cases/{case_id}/assets", "upload_asset") in routes
    assert ("POST", "/cases/{case_id}/search", "search_case") in routes
    assert ("GET", "/ping", "ping") in routes
    assert not any(r[1] == "/" for r in routes)


def test_fastapi_dynamic_route_falls_back_to_slash(tmp_path: Path) -> None:
    """Non-constant route expressions still fall back safely to '/'."""
    app_py = tmp_path / "app.py"
    app_py.write_text(
        """\
from fastapi import FastAPI

app = FastAPI()


def make_route() -> str:
    return "/dynamic"


DYNAMIC_ROUTE = make_route()


@app.get(DYNAMIC_ROUTE)
def dynamic_ep() -> dict:
    return {}
""",
        encoding="utf-8",
    )

    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=tmp_path,
        files=[app_py],
    )
    res = plugin.index_unit_tier2(unit)
    http_eps = [e for e in res.entrypoints if e["kind"] == "http"]
    assert len(http_eps) == 1
    assert http_eps[0]["route_or_trigger"] == "/"


def test_ts_barrel_star_and_named_reexports_and_cycle_guard(tmp_path: Path) -> None:
    """TS barrel re-exports (star, named, aliased, multi-hop) resolve to target fqnames."""
    src = tmp_path / "web" / "src"
    (src / "routes").mkdir(parents=True)
    (src / "layout").mkdir(parents=True)
    (src / "deep" / "inner").mkdir(parents=True)
    (src / "cycle").mkdir(parents=True)

    (src / "layout" / "AppLayout.tsx").write_text(
        "export function AppLayout({ children }: { children?: unknown }) {\n"
        "  return <div>{children}</div>;\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "layout" / "index.ts").write_text(
        "export * from './AppLayout';\n",
        encoding="utf-8",
    )

    (src / "routes" / "AppRoutes.tsx").write_text(
        "import { AppLayout } from '../layout';\n"
        "export function AppRoutes() {\n"
        "  return <AppLayout />;\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "routes" / "index.ts").write_text(
        "export { AppRoutes } from './AppRoutes';\n"
        "export { AppRoutes as RoutesAlias } from './AppRoutes';\n",
        encoding="utf-8",
    )

    (src / "deep" / "inner" / "Widget.tsx").write_text(
        "export function Widget() { return <span />; }\n",
        encoding="utf-8",
    )
    (src / "deep" / "inner" / "index.ts").write_text(
        "export * from './Widget';\n",
        encoding="utf-8",
    )
    (src / "deep" / "index.ts").write_text(
        "export * from './inner';\n",
        encoding="utf-8",
    )

    # Cyclic barrel for a missing symbol should terminate cleanly.
    (src / "cycle" / "a.ts").write_text("export * from './b';\n", encoding="utf-8")
    (src / "cycle" / "b.ts").write_text("export * from './a';\n", encoding="utf-8")

    (src / "App.tsx").write_text(
        "import { AppRoutes, RoutesAlias } from './routes';\n"
        "import { Widget } from './deep';\n"
        "import { Missing } from './cycle/a';\n"
        "export default function App() {\n"
        "  Missing();\n"
        "  return <><AppRoutes /><RoutesAlias /><Widget /></>;\n"
        "}\n",
        encoding="utf-8",
    )

    files = sorted(p for p in src.rglob("*") if p.is_file())
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:root",
        name="root",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})

    app_refs = {
        (r["ref_kind"], r["symbol_fqname"])
        for r in res.references
        if r["file_path"] == "web/src/App.tsx"
    }
    assert ("import", "web.src.routes.AppRoutes.AppRoutes") in app_refs
    assert ("call", "web.src.routes.AppRoutes.AppRoutes") in app_refs
    assert ("import", "web.src.deep.inner.Widget.Widget") in app_refs
    assert ("call", "web.src.deep.inner.Widget.Widget") in app_refs

    routes_refs = {
        (r["ref_kind"], r["symbol_fqname"])
        for r in res.references
        if r["file_path"] == "web/src/routes/AppRoutes.tsx"
    }
    assert ("import", "web.src.layout.AppLayout.AppLayout") in routes_refs
    assert ("call", "web.src.layout.AppLayout.AppLayout") in routes_refs


def test_ts_barrel_eliminates_orphan_entrypoints_end_to_end(tmp_path: Path) -> None:
    """End-to-end index + check_arch reports zero orphan entrypoints across TS barrels."""
    repo = tmp_path / "repo"
    src = repo / "web" / "src"
    (src / "routes").mkdir(parents=True)
    (src / "layout").mkdir(parents=True)

    (src / "layout" / "AppLayout.tsx").write_text(
        "export function AppLayout({ children }: { children?: unknown }) {\n"
        "  return <main>{children}</main>;\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "layout" / "index.ts").write_text(
        "export * from './AppLayout';\n",
        encoding="utf-8",
    )
    (src / "routes" / "AppRoutes.tsx").write_text(
        "import { AppLayout } from '../layout';\n"
        "export function AppRoutes() {\n"
        '  return <Routes><Route path="/home" element={<AppLayout />} /></Routes>;\n'
        "}\n",
        encoding="utf-8",
    )
    (src / "routes" / "index.ts").write_text(
        "export * from './AppRoutes';\n",
        encoding="utf-8",
    )
    (src / "App.tsx").write_text(
        "import { AppRoutes } from './routes';\n"
        "export default function App() {\n"
        "  return <AppRoutes />;\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "main.tsx").write_text(
        "import { createRoot } from 'react-dom/client';\n"
        "import App from './App';\n"
        "createRoot(document.getElementById('root')!).render(<App />);\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    main(["index", "--offline", str(repo), "--cache-dir", str(cache)])
    report = check_arch(repo, cache_dir=cache)
    assert report.orphan_entrypoints == []


def test_ts_barrel_named_reexport_shadows_star(tmp_path: Path) -> None:
    """Explicit named re-exports shadow star re-exports in the same barrel."""
    src = tmp_path / "src"
    src.mkdir(parents=True)

    (src / "a_impl.ts").write_text("export function Foo() { return 1; }\n", encoding="utf-8")
    (src / "a.ts").write_text("export { Foo } from './a_impl';\n", encoding="utf-8")
    (src / "b.ts").write_text("export function Bar() { return 2; }\n", encoding="utf-8")
    (src / "index.ts").write_text(
        "export { Foo as Bar } from './a';\nexport * from './b';\n",
        encoding="utf-8",
    )
    (src / "app.ts").write_text(
        "import { Bar } from '.';\nexport function run() { return Bar(); }\n",
        encoding="utf-8",
    )

    files = sorted(src.glob("*.ts"))
    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:root",
            name="root",
            language="typescript",
            root_dir=tmp_path,
            files=files,
        ),
        {},
    )
    app_refs = {
        (r["ref_kind"], r["symbol_fqname"])
        for r in res.references
        if r["file_path"] == "src/app.ts"
    }
    assert ("import", "src.a_impl.Foo") in app_refs
    assert ("call", "src.a_impl.Foo") in app_refs
    assert ("import", "src.b.Bar") not in app_refs
    assert ("call", "src.b.Bar") not in app_refs


def test_ts_barrel_local_singleton_shadows_star(tmp_path: Path) -> None:
    """A module's own singleton export is not overwritten by a star re-export."""
    src = tmp_path / "src"
    src.mkdir(parents=True)

    (src / "Client.ts").write_text(
        "export class LocalClient { ping() {} }\n",
        encoding="utf-8",
    )
    (src / "other.ts").write_text(
        "export class OtherClient { ping() {} }\nexport const client = new OtherClient();\n",
        encoding="utf-8",
    )
    (src / "barrel.ts").write_text(
        "import { LocalClient } from './Client';\n"
        "export const client = new LocalClient();\n"
        "export * from './other';\n",
        encoding="utf-8",
    )
    (src / "app.ts").write_text(
        "import { client } from './barrel';\nexport function run() { client.ping(); }\n",
        encoding="utf-8",
    )

    files = sorted(src.glob("*.ts"))
    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:root",
            name="root",
            language="typescript",
            root_dir=tmp_path,
            files=files,
        ),
        {},
    )
    app_refs = {
        (r["ref_kind"], r["symbol_fqname"])
        for r in res.references
        if r["file_path"] == "src/app.ts"
    }
    assert ("import", "src.barrel.client") in app_refs
    assert ("call", "src.Client.LocalClient.ping") in app_refs
    assert ("import", "src.other.client") not in app_refs
    assert ("call", "src.other.OtherClient.ping") not in app_refs
