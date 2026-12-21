# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for W3-5 Tier-1 SCIP merge fqname and entrypoint alignment."""

from __future__ import annotations

from pathlib import Path

from arch_indexer import scip_pb2
from arch_indexer.plugins.base import IndexingTier, IndexResult, IndexUnit
from arch_indexer.plugins.scip import ingest_scip


def test_scip_subunit_workdir_aligns_ts_fqname_to_repo_module(tmp_path: Path) -> None:
    """SCIP run in a sub-unit work_dir must align fqnames to repo-relative Tier-2 modules."""
    repo = tmp_path / "repo"
    ctrl_dir = repo / "server" / "src" / "browser-management"
    ctrl_dir.mkdir(parents=True)
    ctrl_file = ctrl_dir / "controller.ts"
    ctrl_file.write_text(
        "export function initializeRemoteBrowserForRecording(): void {\n  return;\n}\n",
        encoding="utf-8",
    )

    scip_sym = (
        "scip-typescript npm maxun-server 1.0.0 "
        "src/browser-management/controller.ts/initializeRemoteBrowserForRecording()."
    )
    index = scip_pb2.Index(
        metadata=scip_pb2.Metadata(project_root=(repo / "server").as_uri()),
        documents=[
            scip_pb2.Document(
                relative_path="src/browser-management/controller.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=scip_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 16, 53],
                    )
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=scip_sym,
                        display_name="initializeRemoteBrowserForRecording",
                        kind=scip_pb2.SymbolInformation.Function,
                    )
                ],
            )
        ],
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    rel_path = "server/src/browser-management/controller.ts"
    expected_fq = "server.src.browser-management.controller.initializeRemoteBrowserForRecording"
    tier2 = IndexResult(
        unit_id="typescript:server",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {
                "path": rel_path,
                "language": "typescript",
                "sha256": "abc",
                "line_count": 3,
                "module": "server.src.browser-management.controller",
            }
        ],
        symbols=[
            {
                "fqname": expected_fq,
                "name": "initializeRemoteBrowserForRecording",
                "kind": "function",
                "file_path": rel_path,
                "start_line": 1,
                "end_line": 3,
                "body_sha256": "abc",
            }
        ],
    )
    unit = IndexUnit(
        unit_id="typescript:server",
        name="server",
        language="typescript",
        root_dir=repo,
        files=[ctrl_file],
    )

    result = ingest_scip(
        scip_path,
        unit,
        work_dir=repo / "server",
        tier2_result=tier2,
    )
    fqnames = {s["fqname"] for s in result.symbols}
    assert (
        "server.src.browser-management.controller.initializeRemoteBrowserForRecording" in fqnames
    ), f"Expected repo-relative fqname, got: {sorted(fqnames)}"


def test_scip_aligns_entrypoint_across_decorator_line_offset(tmp_path: Path) -> None:
    """Entrypoint on decorator line aligns to SCIP def symbol even when ep.name is route."""
    repo = tmp_path / "repo"
    app_dir = repo / "app"
    app_dir.mkdir(parents=True)
    routes_file = app_dir / "routes.py"
    routes_file.write_text(
        "@router.get('/items')\n@require_auth\ndef list_items():\n    return []\n",
        encoding="utf-8",
    )

    scip_sym = "scip-python python pkg 0.1 app/routes/ItemsHandler#list_items()."
    index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="app/routes.py",
                language="Python",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=scip_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[2, 4, 14],
                    )
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=scip_sym,
                        display_name="list_items",
                        kind=scip_pb2.SymbolInformation.Method,
                    )
                ],
            )
        ]
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    tier2 = IndexResult(
        unit_id="python:root",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {
                "path": "app/routes.py",
                "language": "python",
                "sha256": "abc",
                "line_count": 4,
                "module": "app.routes",
            }
        ],
        symbols=[
            {
                "fqname": "app.routes.list_items",
                "name": "list_items",
                "kind": "method",
                "file_path": "app/routes.py",
                "start_line": 1,
                "end_line": 4,
                "body_sha256": "abc",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /items",
                "method": "GET",
                "route_or_trigger": "/items",
                "file_path": "app/routes.py",
                "line": 1,
                "symbol_fqname": "app.routes.list_items",
            }
        ],
    )
    unit = IndexUnit(
        unit_id="python:root", name="root", language="python", root_dir=repo, files=[routes_file]
    )

    result = ingest_scip(scip_path, unit, tier2_result=tier2)
    assert result.entrypoints[0]["symbol_fqname"] == "app.routes.ItemsHandler.list_items"


def test_scip_aligns_entrypoint_to_variable_arrow_handler(tmp_path: Path) -> None:
    """Entrypoint for a SCIP variable (arrow function) aligns when non-synthetic."""
    repo = tmp_path / "repo"
    src_dir = repo / "src"
    src_dir.mkdir(parents=True)
    users_file = src_dir / "users.ts"
    users_file.write_text(
        "export const getUsers = () => [];\n",
        encoding="utf-8",
    )

    scip_sym = "scip-typescript npm app 1.0.0 src/users.ts/getUsers."
    index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="src/users.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=scip_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 13, 21],
                    )
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=scip_sym,
                        display_name="getUsers",
                        kind=scip_pb2.SymbolInformation.Variable,
                    )
                ],
            )
        ]
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    tier2 = IndexResult(
        unit_id="typescript:root",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {
                "path": "src/users.ts",
                "language": "typescript",
                "sha256": "abc",
                "line_count": 1,
                "module": "src.users",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /users",
                "method": "GET",
                "route_or_trigger": "/users",
                "file_path": "src/users.ts",
                "line": 1,
                "symbol_fqname": None,
            }
        ],
    )
    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=repo,
        files=[users_file],
    )

    result = ingest_scip(scip_path, unit, tier2_result=tier2)
    assert result.entrypoints[0]["symbol_fqname"] == "src.users.getUsers"


def test_scip_tsconfig_subdir_aligns_ts_fqname_when_workdir_is_root(tmp_path: Path) -> None:
    """SCIP run from repo root with a subdir tsconfig aligns package-relative TS fqnames."""
    repo = tmp_path / "repo"
    ctrl_dir = repo / "server" / "src" / "browser-management"
    ctrl_dir.mkdir(parents=True)
    ctrl_file = ctrl_dir / "controller.ts"
    ctrl_file.write_text(
        "export function initializeRemoteBrowserForRecording(): void {\n  return;\n}\n",
        encoding="utf-8",
    )

    scip_sym = (
        "scip-typescript npm maxun-server 1.0.0 "
        "src/browser-management/controller.ts/initializeRemoteBrowserForRecording()."
    )
    index = scip_pb2.Index(
        metadata=scip_pb2.Metadata(project_root=repo.as_uri()),
        documents=[
            scip_pb2.Document(
                relative_path="server/src/browser-management/controller.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=scip_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 16, 53],
                    )
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=scip_sym,
                        display_name="initializeRemoteBrowserForRecording",
                        kind=scip_pb2.SymbolInformation.Function,
                    )
                ],
            )
        ],
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    rel_path = "server/src/browser-management/controller.ts"
    expected_fq = "server.src.browser-management.controller.initializeRemoteBrowserForRecording"
    tier2 = IndexResult(
        unit_id="typescript:server",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {
                "path": rel_path,
                "language": "typescript",
                "sha256": "abc",
                "line_count": 3,
                "module": "server.src.browser-management.controller",
            }
        ],
        symbols=[
            {
                "fqname": expected_fq,
                "name": "initializeRemoteBrowserForRecording",
                "kind": "function",
                "file_path": rel_path,
                "start_line": 1,
                "end_line": 3,
                "body_sha256": "abc",
            }
        ],
    )
    unit = IndexUnit(
        unit_id="typescript:server",
        name="server",
        language="typescript",
        root_dir=repo,
        files=[ctrl_file],
        metadata={"tsconfig": "server/tsconfig.json"},
    )

    result = ingest_scip(scip_path, unit, tier2_result=tier2)
    fqnames = {s["fqname"] for s in result.symbols}
    assert expected_fq in fqnames, f"Expected repo-relative fqname, got: {sorted(fqnames)}"


def test_scip_entrypoint_prefers_overlapping_method_over_nearby_sibling(tmp_path: Path) -> None:
    """Overlapping SCIP method span wins over an earlier same-named method within 5 lines."""
    repo = tmp_path / "repo"
    app_dir = repo / "app"
    app_dir.mkdir(parents=True)
    views_file = app_dir / "views.py"
    views_file.write_text(
        "class PublicView:\n"
        "    @router.get('/public')\n"
        "    def get(self):\n"
        "        return 'ok'\n"
        "\n"
        "class AdminView:\n"
        "    @require_admin\n"
        "    def get(self):\n"
        "        return 'secret'\n",
        encoding="utf-8",
    )

    pub_sym = "scip-python python pkg 0.1 app/views/PublicView#get()."
    admin_sym = "scip-python python pkg 0.1 app/views/AdminView#get()."
    index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="app/views.py",
                language="Python",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=pub_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[2, 8, 11],
                    ),
                    scip_pb2.Occurrence(
                        symbol=admin_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[7, 8, 11],
                    ),
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=pub_sym,
                        display_name="get",
                        kind=scip_pb2.SymbolInformation.Method,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=admin_sym,
                        display_name="get",
                        kind=scip_pb2.SymbolInformation.Method,
                    ),
                ],
            )
        ]
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    tier2 = IndexResult(
        unit_id="python:root",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {
                "path": "app/views.py",
                "language": "python",
                "sha256": "abc",
                "line_count": 9,
                "module": "app.views",
            }
        ],
        symbols=[
            {
                "fqname": "app.views.PublicView.get",
                "name": "get",
                "kind": "method",
                "file_path": "app/views.py",
                "start_line": 2,
                "end_line": 4,
                "body_sha256": "abc",
            },
            {
                "fqname": "app.views.AdminView.get",
                "name": "get",
                "kind": "method",
                "file_path": "app/views.py",
                "start_line": 7,
                "end_line": 9,
                "body_sha256": "def",
            },
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /admin",
                "method": "GET",
                "route_or_trigger": "/admin",
                "file_path": "app/views.py",
                "line": 7,
                "symbol_fqname": "app.views.AdminView.get",
            }
        ],
    )
    unit = IndexUnit(
        unit_id="python:root", name="root", language="python", root_dir=repo, files=[views_file]
    )

    result = ingest_scip(scip_path, unit, tier2_result=tier2)
    assert result.entrypoints[0]["symbol_fqname"] == "app.views.AdminView.get"


def test_scip_var_fallback_does_not_clobber_resolved_handler(tmp_path: Path) -> None:
    """Line-only variable fallback must not overwrite an already-resolved handler symbol."""
    repo = tmp_path / "repo"
    src_dir = repo / "src"
    src_dir.mkdir(parents=True)
    routes_file = src_dir / "routes.ts"
    routes_file.write_text(
        "export const usersHandler = () => [];\n"
        "const route = router.get('/users', usersHandler);\n"
        "const extRoute = router.get('/ext', externalHandler);\n",
        encoding="utf-8",
    )

    handler_sym = "scip-typescript npm app 1.0.0 src/routes.ts/usersHandler."
    route_sym = "scip-typescript npm app 1.0.0 src/routes.ts/route."
    ext_route_sym = "scip-typescript npm app 1.0.0 src/routes.ts/extRoute."
    index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="src/routes.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=handler_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 13, 25],
                    ),
                    scip_pb2.Occurrence(
                        symbol=route_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[1, 6, 11],
                    ),
                    scip_pb2.Occurrence(
                        symbol=ext_route_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[2, 6, 14],
                    ),
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=handler_sym,
                        display_name="usersHandler",
                        kind=scip_pb2.SymbolInformation.Variable,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=route_sym,
                        display_name="route",
                        kind=scip_pb2.SymbolInformation.Variable,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=ext_route_sym,
                        display_name="extRoute",
                        kind=scip_pb2.SymbolInformation.Variable,
                    ),
                ],
            )
        ]
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    tier2 = IndexResult(
        unit_id="typescript:root",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {
                "path": "src/routes.ts",
                "language": "typescript",
                "sha256": "abc",
                "line_count": 3,
                "module": "src.routes",
            }
        ],
        symbols=[
            {
                "fqname": "src.routes.usersHandler_t2",
                "name": "usersHandler",
                "kind": "function",
                "file_path": "src/routes.ts",
                "start_line": 1,
                "end_line": 1,
                "body_sha256": "abc",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /users",
                "method": "GET",
                "route_or_trigger": "/users",
                "file_path": "src/routes.ts",
                "line": 2,
                "symbol_fqname": "src.routes.usersHandler_t2",
            },
            {
                "kind": "http",
                "name": "GET /ext",
                "method": "GET",
                "route_or_trigger": "/ext",
                "file_path": "src/routes.ts",
                "line": 3,
                "symbol_fqname": "other.handlers.externalHandler",
            },
        ],
    )
    unit = IndexUnit(
        unit_id="typescript:root",
        name="root",
        language="typescript",
        root_dir=repo,
        files=[routes_file],
    )

    result = ingest_scip(scip_path, unit, tier2_result=tier2)
    by_route = {ep["route_or_trigger"]: ep["symbol_fqname"] for ep in result.entrypoints}
    assert by_route["/users"] == "src.routes.usersHandler"
    assert by_route["/ext"] == "other.handlers.externalHandler"


def test_scip_symbol_context_subprefix_overrides_root_and_normalizes_tsconfig(
    tmp_path: Path,
) -> None:
    """Active unit sub-prefix overrides earlier root prefix and handles backslash tsconfig."""
    repo = tmp_path / "repo"
    app_dir = repo / "server" / "src"
    app_dir.mkdir(parents=True)
    app_file = app_dir / "app.ts"
    app_file.write_text("start();\n", encoding="utf-8")

    start_sym = "scip-typescript npm maxun-server 1.0.0 src/index.ts/start()."
    index = scip_pb2.Index(
        metadata=scip_pb2.Metadata(project_root=repo.as_uri()),
        documents=[
            scip_pb2.Document(
                relative_path="server/src/app.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=start_sym,
                        symbol_roles=0,
                        range=[0, 0, 5],
                    )
                ],
            )
        ],
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    unit = IndexUnit(
        unit_id="typescript:server",
        name="server",
        language="typescript",
        root_dir=repo,
        files=[app_file],
        metadata={"tsconfig": r"server\tsconfig.json"},
    )
    symbol_context = {
        "file_records": {
            "typescript": [
                {"path": "src/index.ts", "module": "src.index"},
                {"path": "server/src/index.ts", "module": "server.src.index"},
            ]
        },
        "fqnames": {"typescript": {"server.src.index.start"}},
        "modules": {"typescript": {"src.index", "server.src.index"}},
    }

    result = ingest_scip(scip_path, unit, symbol_context=symbol_context)
    ref_targets = {r["symbol_fqname"] for r in result.references}
    assert "server.src.index.start" in ref_targets, f"Got ref targets: {sorted(ref_targets)}"
    assert "src.index.start" not in ref_targets
