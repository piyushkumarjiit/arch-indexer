# SPDX-License-Identifier: FSL-1.1-ALv2
"""Parity tests for Tier-1 SCIP route-linking, fqname alignment, reach merge, and timeouts."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from arch_indexer import scip_pb2
from arch_indexer.bench import run as bench_run
from arch_indexer.plugins.base import FallbackSignal, IndexingTier, IndexResult, IndexUnit
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.plugins.scip import ingest_scip
from arch_indexer.plugins.scip_routes import enrich_scip_entrypoints


def test_bench_tier1_bounds_unit_timeout_and_repo_timeout(tmp_path: Path) -> None:
    """Tier-1 bench runs bound per-unit timeouts to 60s and expand default 300s repo timeout."""
    captured: list[list[str]] = []

    def fake_cmd(cmd: list[str], timeout_sec: int, **_kw: object) -> tuple[Any, ...]:
        captured.append(list(cmd))
        return 0, 1.0, 10.0, "", "", False

    with patch.object(bench_run, "run_timed_cmd", side_effect=fake_cmd):
        bench_run._run_index(
            ["arch-indexer"], tmp_path / "r", tmp_path / "c", tmp_path / "d", 300, offline=False
        )
    idx = captured[0].index("--unit-timeout-sec")
    assert captured[0][idx + 1] == "60"

    corpus = tmp_path / "corpus.toml"
    corpus.write_text(
        f'[[repos]]\nslug = "demo"\nrepo = "o/r"\nsha = "{"a" * 40}"\n'
        'track = "holdout_v2"\nsize_class = "small"\nlanguages = ["python"]\n'
        'framework_versions = {}\nlicense = "MIT"\n',
        encoding="utf-8",
    )
    seen_timeouts: list[int] = []

    def fake_repo(
        _e: object, _s: Path, timeout_sec: int, *_a: object, **_kw: object
    ) -> dict[str, Any]:
        seen_timeouts.append(timeout_sec)
        return {"slug": "demo", "track": "holdout_v2", "status": "PASS", "scores": {}}

    with patch.object(bench_run, "benchmark_repo", side_effect=fake_repo):
        bench_run.run_benchmark(
            corpus,
            tmp_path / "s",
            tmp_path / "o.json",
            track="holdout_v2",
            tier1=True,
        )
        bench_run.run_benchmark(
            corpus,
            tmp_path / "s",
            tmp_path / "o.json",
            track="holdout_v2",
            timeout_sec=300,
            tier1=True,
        )
        bench_run.run_benchmark(
            corpus,
            tmp_path / "s",
            tmp_path / "o.json",
            track="holdout_v2",
            tier1=False,
        )
        bench_run.main(
            [
                "--corpus",
                str(corpus),
                "--scratch",
                str(tmp_path / "s"),
                "--out",
                str(tmp_path / "o.json"),
                "--track",
                "holdout_v2",
                "--tier1",
            ]
        )
        bench_run.main(
            [
                "--corpus",
                str(corpus),
                "--scratch",
                str(tmp_path / "s"),
                "--out",
                str(tmp_path / "o.json"),
                "--track",
                "holdout_v2",
                "--tier1",
                "--timeout-sec",
                "300",
            ]
        )
    assert seen_timeouts == [600, 300, 300, 600, 300]


def test_scip_fqname_alignment_and_entrypoint_parity(tmp_path: Path) -> None:
    """SCIP ingestion aligns module prefixes and preserves Tier-2 entrypoint fqnames."""
    pkg = tmp_path / "src" / "app"
    pkg.mkdir(parents=True)
    src = pkg / "routes.py"
    src.write_text(
        "def get_items():\n    return fetch_items()\n\ndef fetch_items():\n    return []\n"
    )

    get_s = "scip-python python demo 0.1 src/app/routes/get_items()."
    fetch_s = "scip-python python demo 0.1 src/app/routes/fetch_items()."
    doc = scip_pb2.Document(
        relative_path="src/app/routes.py",
        language="Python",
        occurrences=[
            scip_pb2.Occurrence(
                symbol=get_s, symbol_roles=scip_pb2.SymbolRole.Definition, range=[0, 4, 13]
            ),
            scip_pb2.Occurrence(symbol=fetch_s, symbol_roles=0, range=[1, 11, 22]),
            scip_pb2.Occurrence(
                symbol=fetch_s, symbol_roles=scip_pb2.SymbolRole.Definition, range=[3, 4, 15]
            ),
        ],
        symbols=[
            scip_pb2.SymbolInformation(
                symbol=get_s, display_name="get_items", kind=scip_pb2.SymbolInformation.Function
            ),
            scip_pb2.SymbolInformation(
                symbol=fetch_s, display_name="fetch_items", kind=scip_pb2.SymbolInformation.Function
            ),
        ],
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(scip_pb2.Index(documents=[doc]).SerializeToString())

    unit = IndexUnit(
        unit_id="python:app", name="app", language="python", root_dir=tmp_path, files=[src]
    )
    tier2 = IndexResult(
        unit_id="python:app",
        tier=IndexingTier.TIER2,
        success=True,
        files=[{"path": "src/app/routes.py", "language": "python", "module": "app.routes"}],
        symbols=[
            {
                "fqname": "app.routes.get_items",
                "name": "get_items",
                "kind": "function",
                "file_path": "src/app/routes.py",
                "start_line": 1,
                "end_line": 2,
                "visibility": "public",
            }
        ],
        entrypoints=[
            {
                "kind": "http_route",
                "name": "get_items",
                "method": "GET",
                "route_or_trigger": "/items",
                "file_path": "src/app/routes.py",
                "line": 1,
                "symbol_fqname": "app.routes.get_items",
            }
        ],
    )
    ctx = {
        "file_records": {"python": [{"path": "src/app/routes.py", "module": "app.routes"}]},
        "fqnames": {"python": {"app.routes.get_items", "app.routes.fetch_items"}},
        "modules": {"python": {"app.routes"}},
    }
    res = ingest_scip(scip_path, unit, tier2_result=tier2, symbol_context=ctx)
    assert res.success
    assert {s["fqname"] for s in res.symbols} >= {"app.routes.get_items", "app.routes.fetch_items"}
    assert res.entrypoints[0]["symbol_fqname"] == "app.routes.get_items"
    assert any(
        r["symbol_fqname"] == "app.routes.fetch_items" and r["ref_kind"] == "call"
        for r in res.references
    )


def test_scip_route_linking_parity(tmp_path: Path) -> None:
    """SCIP route enrichment propagates inherited auth and router mounts."""
    (tmp_path / "app.py").write_text(
        "from routes import router\napp.include_router(router, prefix='/v1')\n"
    )
    (tmp_path / "routes.py").write_text("@router.get('/list')\ndef list_users():\n    return []\n")
    symbols = [
        {"fqname": "routes.router", "name": "router", "kind": "variable", "file_path": "routes.py"},
        {"fqname": "api.BaseCtrl", "name": "BaseCtrl", "kind": "interface", "file_path": "api.py"},
        {"fqname": "api.BaseCtrl.list_users", "name": "list_users", "kind": "method"},
        {"fqname": "impl.UserCtrl", "name": "UserCtrl", "kind": "class", "file_path": "impl.py"},
        {
            "fqname": "impl.UserCtrl.list_users",
            "name": "list_users",
            "kind": "method",
            "file_path": "impl.py",
            "start_line": 10,
            "end_line": 12,
        },
    ]
    refs = [
        {
            "symbol_fqname": "routes.router",
            "file_path": "app.py",
            "line": 2,
            "col": 19,
            "ref_kind": "read",
        }
    ]
    rels = [
        {"source_fqname": "impl.UserCtrl", "target_fqname": "api.BaseCtrl", "kind": "implements"}
    ]
    eps = [
        {
            "kind": "http_route",
            "name": "list_users",
            "method": "GET",
            "route_or_trigger": "/list",
            "file_path": "routes.py",
            "line": 2,
            "symbol_fqname": "routes.list_users",
        },
        {
            "kind": "http_route",
            "name": "list_users",
            "method": "GET",
            "route_or_trigger": "/admin/users",
            "file_path": "api.py",
            "line": 5,
            "symbol_fqname": "api.BaseCtrl.list_users",
            "auth_symbols_json": json.dumps(["auth.require_admin"]),
        },
    ]
    by_fq = {
        ep["symbol_fqname"]: ep
        for ep in enrich_scip_entrypoints(
            eps, symbols=symbols, references=refs, symbol_relations=rels, unit_root=tmp_path
        )
    }
    assert by_fq["routes.list_users"]["route_or_trigger"] == "/v1/list"
    assert by_fq["impl.UserCtrl.list_users"]["route_or_trigger"] == "/admin/users"
    assert json.loads(by_fq["impl.UserCtrl.list_users"]["auth_symbols_json"]) == [
        "auth.require_admin"
    ]


def test_scip_ts_reach_merge_preserves_tier2_fallback_calls(tmp_path: Path) -> None:
    """TypeScript SCIP ingestion keeps Tier-2 variable symbols and unresolved call edges."""
    ts_file = tmp_path / "src" / "handler.ts"
    ts_file.parent.mkdir(parents=True)
    ts_file.write_text("export const run = () => helper();\n")
    run_sym = "scip-typescript npm demo 1.0 src/`handler.ts`/run()."
    doc = scip_pb2.Document(
        relative_path="src/handler.ts",
        language="TypeScript",
        occurrences=[
            scip_pb2.Occurrence(
                symbol=run_sym, symbol_roles=scip_pb2.SymbolRole.Definition, range=[0, 13, 16]
            )
        ],
        symbols=[
            scip_pb2.SymbolInformation(
                symbol=run_sym, display_name="run", kind=scip_pb2.SymbolInformation.Function
            )
        ],
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(scip_pb2.Index(documents=[doc]).SerializeToString())
    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=tmp_path,
        files=[ts_file],
    )
    tier2 = IndexResult(
        unit_id="typescript:root",
        tier=IndexingTier.TIER2,
        success=True,
        files=[{"path": "src/handler.ts", "language": "typescript", "module": "src.handler"}],
        symbols=[
            {
                "fqname": "src.handler.cfg",
                "name": "cfg",
                "kind": "variable",
                "file_path": "src/handler.ts",
                "start_line": 1,
                "end_line": 1,
            }
        ],
        references=[
            {
                "symbol_fqname": "src.lib.helper",
                "file_path": "src/handler.ts",
                "line": 1,
                "col": 25,
                "ref_kind": "call",
            }
        ],
    )
    res = ingest_scip(scip_path, unit, tier2_result=tier2)
    assert any(s["fqname"] == "src.handler.cfg" for s in res.symbols)
    assert any(
        r["symbol_fqname"] == "src.lib.helper" and r["ref_kind"] == "call" for r in res.references
    )


def test_tier1_timeout_and_build_failure_fallback_signals(tmp_path: Path) -> None:
    """Python timeout and Go build_failure cleanly emit FallbackSignal for Tier-2 fallback."""
    py_file = tmp_path / "app.py"
    py_file.write_text("x = 1\n")
    py_unit = IndexUnit(
        unit_id="python:root", name="root", language="python", root_dir=tmp_path, files=[py_file]
    )
    mock_status = MagicMock(installed=True, install_path=Path("/usr/bin/true"))
    with (
        patch("arch_indexer.plugins.python_plugin.check_tool_status", return_value=mock_status),
        patch("arch_indexer.plugins.python_plugin.shutil.which", return_value="/usr/bin/node"),
        patch(
            "arch_indexer.plugins.python_plugin.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["scip-python"], timeout=60),
        ),
    ):
        py_res = PythonPlugin().index_unit_tier1(
            py_unit, {"cache_dir": str(tmp_path), "unit_timeout_sec": 60}
        )
    assert isinstance(py_res, FallbackSignal)
    assert py_res.reason == "timeout"

    (tmp_path / "go.mod").write_text("module demo\ngo 1.24\n")
    go_file = tmp_path / "main.go"
    go_file.write_text("package main\nfunc main() {}\n")
    go_unit = IndexUnit(
        unit_id="go:root", name="root", language="go", root_dir=tmp_path, files=[go_file]
    )
    mock_proc = MagicMock(returncode=1, stderr="toolchain not available", stdout="")
    with (
        patch(
            "arch_indexer.plugins.go_plugin.check_host_runtimes",
            return_value={"go": MagicMock(available=True)},
        ),
        patch("arch_indexer.plugins.go_plugin.check_tool_status", return_value=mock_status),
        patch("arch_indexer.plugins.go_plugin.subprocess.run", return_value=mock_proc),
    ):
        go_res = GoPlugin().index_unit_tier1(go_unit, {"cache_dir": str(tmp_path)})
    assert isinstance(go_res, FallbackSignal)
    assert go_res.reason == "build_failure"
