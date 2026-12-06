from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.checks.arch import CODE_DEAD_MODULE
from arch_indexer.cli import main
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts(tmp_path: Path, files: dict[str, str]):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    unit = IndexUnit(
        unit_id="typescript:test",
        name="test",
        language="typescript",
        root_dir=tmp_path,
        files=[tmp_path / rel for rel in files],
    )
    return TypeScriptPlugin().index_unit_tier2(unit)


def test_jsx_component_refs_tsx_and_js(tmp_path: Path) -> None:
    files = {
        "src/CompareModal.tsx": "export function CompareModal() { return null; }\n",
        "src/ns.tsx": "export namespace Ns { export function Sub() { return null; } }\n",
        "src/Page.tsx": (
            "import React, { Fragment } from 'react';\n"
            "import { CompareModal } from './CompareModal';\n"
            "import { Ns } from './ns';\n"
            "export function Page() {\n"
            "  return (\n"
            "    <>\n"
            "      <Fragment>\n"
            "        <React.Fragment>\n"
            "          <div className='box'>\n"
            "            <svg:path d='M0 0' />\n"
            "            <CompareModal />\n"
            "            <Ns.Sub>ok</Ns.Sub>\n"
            "          </div>\n"
            "        </React.Fragment>\n"
            "      </Fragment>\n"
            "    </>\n"
            "  );\n"
            "}\n"
        ),
        "src/LegacyJsPage.js": (
            "import { CompareModal } from './CompareModal';\n"
            "export function LegacyJsPage() {\n"
            "  return <div><CompareModal /></div>;\n"
            "}\n"
        ),
    }
    res = _index_ts(tmp_path, files)
    assert res.success is True

    page_calls = [
        r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == "src/Page.tsx" and r["ref_kind"] == "call"
    ]
    assert "src.CompareModal.CompareModal" in page_calls
    assert "src.ns.Ns.Sub" in page_calls
    for skipped in ("div", "Fragment", "React.Fragment", "svg:path", ""):
        assert skipped not in page_calls

    js_calls = [
        r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == "src/LegacyJsPage.js" and r["ref_kind"] == "call"
    ]
    assert "src.CompareModal.CompareModal" in js_calls
    assert "div" not in js_calls


def test_dynamic_import_ternary_clears_dead_module(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "demo").mkdir(parents=True)
    (repo / "src" / "demo" / "BoothDemo.tsx").write_text(
        "export function BoothDemo() { return <section>demo</section>; }\n",
        encoding="utf-8",
    )
    (repo / "src" / "App.tsx").write_text(
        "import React, { lazy } from 'react';\n"
        "const cond = true;\n"
        "const BoothDemo = cond\n"
        "  ? lazy(() => import('./demo/BoothDemo').then((m) => ({ default: m.BoothDemo })))\n"
        "  : null;\n"
        "export function App() {\n"
        "  return BoothDemo ? <BoothDemo /> : null;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "index.tsx").write_text(
        "import { App } from './App';\nwindow.addEventListener('load', () => { App(); });\n",
        encoding="utf-8",
    )

    docs_dir = tmp_path / "docs"
    cache_dir = tmp_path / "cache"
    assert main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
        ]
    ) in (0, 2)
    capsys.readouterr()

    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=repo,
        files=[
            repo / "src" / "demo" / "BoothDemo.tsx",
            repo / "src" / "App.tsx",
            repo / "src" / "index.tsx",
        ],
    )
    ts_res = TypeScriptPlugin().index_unit_tier2(unit)
    app_imports = [
        r["symbol_fqname"]
        for r in ts_res.references
        if r["file_path"] == "src/App.tsx" and r["ref_kind"] == "import"
    ]
    assert "src.demo.BoothDemo" in app_imports

    main(
        [
            "check-arch",
            str(repo),
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
            "--format",
            "json",
        ]
    )
    report = json.loads(capsys.readouterr().out)
    dead_mods = {m["module_id"] for m in report.get("dead_modules", [])}
    dead_codes = [e for e in report.get("errors", []) if e.get("code") == CODE_DEAD_MODULE]
    assert "mod:src/demo" not in dead_mods
    assert not any("src/demo" in str(e) for e in dead_codes)


def test_this_method_resolution_and_negative_controls(tmp_path: Path) -> None:
    files = {
        "src/cpaWatermarkService.ts": (
            "export class CpaWatermarkService {\n"
            "  private fieldArrow = () => this.executeRun();\n"
            "  run() {\n"
            "    this.executeRun();\n"
            "    const inner = () => {\n"
            "      this.executeRun();\n"
            "    };\n"
            "    inner();\n"
            "    function standalone() {\n"
            "      this.executeRun();\n"
            "    }\n"
            "    function* genDecl() {\n"
            "      this.executeRun();\n"
            "    }\n"
            "    const genExpr = function* () {\n"
            "      this.executeRun();\n"
            "    };\n"
            "    const obj = {\n"
            "      f() {\n"
            "        this.executeRun();\n"
            "      },\n"
            "    };\n"
            "    return { standalone, genDecl, genExpr, obj };\n"
            "  }\n"
            "  executeRun() {}\n"
            "}\n"
        ),
    }
    res = _index_ts(tmp_path, files)
    assert res.success is True

    calls_by_line = {
        r["line"]: r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == "src/cpaWatermarkService.ts" and r["ref_kind"] == "call"
    }
    # Line 2: fieldArrow = () => this.executeRun()
    assert calls_by_line[2] == "src.cpaWatermarkService.CpaWatermarkService.executeRun"
    # Line 4: direct method call this.executeRun()
    assert calls_by_line[4] == "src.cpaWatermarkService.CpaWatermarkService.executeRun"
    # Line 6: nested arrow_function this.executeRun()
    assert calls_by_line[6] == "src.cpaWatermarkService.CpaWatermarkService.executeRun"
    # Line 10: function declaration does not bind class `this`
    assert calls_by_line[10] == "this.executeRun"
    # Line 13: generator function declaration does not bind class `this`
    assert calls_by_line[13] == "this.executeRun"
    # Line 16: generator function expression does not bind class `this`
    assert calls_by_line[16] == "this.executeRun"
    # Line 20: object-literal method does not bind class `this`
    assert calls_by_line[20] == "this.executeRun"
