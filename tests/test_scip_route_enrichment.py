# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for deterministic Tier-1 SCIP route enrichment (scip_routes.py)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer import scip_pb2
from arch_indexer.plugins.base import IndexingTier, IndexResult, IndexUnit
from arch_indexer.plugins.scip import ingest_scip
from arch_indexer.plugins.scip_routes import (
    _CONST_ASSIGN_RE,
    _read_static_string_constant,
    enrich_scip_entrypoints,
)


def test_scip_propagates_inherited_interface_route_and_auth(tmp_path: Path) -> None:
    """Annotated interface + concrete impl emits concrete entrypoint + inherited auth guard."""
    repo = tmp_path / "repo"
    src = repo / "src" / "main" / "java" / "com" / "acme"
    src.mkdir(parents=True)

    (src / "UsersApi.java").write_text(
        "package com.acme;\n"
        "public interface UsersApi {\n"
        "  String getUser(String id);\n"
        "  String listUsers();\n"
        "}\n"
    )
    (src / "UsersController.java").write_text(
        "package com.acme;\n"
        "public class UsersController implements UsersApi {\n"
        "  public String getUser(String id) { return id; }\n"
        '  public String listUsers() { return "[]"; }\n'
        "}\n"
    )

    iface_sym = "semanticdb maven com.acme 1.0 com/acme/UsersApi#"
    iface_get = "semanticdb maven com.acme 1.0 com/acme/UsersApi#getUser()."
    iface_list = "semanticdb maven com.acme 1.0 com/acme/UsersApi#listUsers()."
    impl_sym = "semanticdb maven com.acme 1.0 com/acme/UsersController#"
    impl_get = "semanticdb maven com.acme 1.0 com/acme/UsersController#getUser()."
    impl_list = "semanticdb maven com.acme 1.0 com/acme/UsersController#listUsers()."

    index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="src/main/java/com/acme/UsersApi.java",
                language="Java",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=iface_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[1, 17, 25],
                    ),
                    scip_pb2.Occurrence(
                        symbol=iface_get,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[2, 9, 16],
                    ),
                    scip_pb2.Occurrence(
                        symbol=iface_list,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[3, 9, 18],
                    ),
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=iface_sym,
                        display_name="UsersApi",
                        kind=scip_pb2.SymbolInformation.Interface,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=iface_get,
                        display_name="getUser",
                        kind=scip_pb2.SymbolInformation.Method,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=iface_list,
                        display_name="listUsers",
                        kind=scip_pb2.SymbolInformation.Method,
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="src/main/java/com/acme/UsersController.java",
                language="Java",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=impl_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[1, 13, 28],
                    ),
                    scip_pb2.Occurrence(
                        symbol=impl_get,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[2, 16, 23],
                    ),
                    scip_pb2.Occurrence(
                        symbol=impl_list,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[3, 16, 25],
                    ),
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=impl_sym,
                        display_name="UsersController",
                        kind=scip_pb2.SymbolInformation.Class,
                        relationships=[
                            scip_pb2.Relationship(symbol=iface_sym, is_implementation=True),
                        ],
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=impl_get,
                        display_name="getUser",
                        kind=scip_pb2.SymbolInformation.Method,
                        relationships=[
                            scip_pb2.Relationship(symbol=iface_get, is_implementation=True),
                        ],
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=impl_list,
                        display_name="listUsers",
                        kind=scip_pb2.SymbolInformation.Method,
                    ),
                ],
            ),
        ]
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(index.SerializeToString())

    tier2 = IndexResult(
        unit_id="java-unit",
        tier=IndexingTier.TIER2,
        success=True,
        files=[
            {"path": "src/main/java/com/acme/UsersApi.java", "module": "com.acme"},
            {"path": "src/main/java/com/acme/UsersController.java", "module": "com.acme"},
        ],
        symbols=[],
        references=[],
        entrypoints=[
            {
                "kind": "http",
                "name": "getUser",
                "method": "GET",
                "route_or_trigger": "/users/{id}",
                "file_path": "src/main/java/com/acme/UsersApi.java",
                "line": 3,
                "symbol_fqname": "com.acme.UsersApi.getUser",
                "auth_symbols_json": json.dumps(["@PreAuthorize('ROLE_USER')"]),
            },
            {
                "kind": "http",
                "name": "listUsers",
                "method": "GET",
                "route_or_trigger": "/users",
                "file_path": "src/main/java/com/acme/UsersApi.java",
                "line": 4,
                "symbol_fqname": "com.acme.UsersApi.listUsers",
                "auth_symbols_json": json.dumps(["@PreAuthorize('ROLE_ADMIN')"]),
            },
            # Concrete controller already defines listUsers route without auth -> do not duplicate,
            # but inherit auth guard from UsersApi.listUsers.
            {
                "kind": "http",
                "name": "listUsers",
                "method": "GET",
                "route_or_trigger": "/users",
                "file_path": "src/main/java/com/acme/UsersController.java",
                "line": 4,
                "symbol_fqname": "com.acme.UsersController.listUsers",
                "auth_symbols_json": "[]",
            },
        ],
    )

    unit = IndexUnit(
        unit_id="java-unit",
        name="acme",
        language="java",
        root_dir=repo,
        files=[src / "UsersApi.java", src / "UsersController.java"],
    )
    result = ingest_scip(scip_path, unit, tier2_result=tier2)

    ctrl_eps = [ep for ep in result.entrypoints if ep["file_path"].endswith("UsersController.java")]
    by_route = {ep["route_or_trigger"]: ep for ep in ctrl_eps}
    assert len(ctrl_eps) == 2
    assert "/users/{id}" in by_route
    inherited_ep = by_route["/users/{id}"]
    assert inherited_ep["method"] == "GET"
    assert inherited_ep["confidence"] == "exact"
    assert inherited_ep["rule_id"] == "scip:inherited_route"
    assert json.loads(inherited_ep["auth_symbols_json"]) == ["@PreAuthorize('ROLE_USER')"]

    assert json.loads(by_route["/users"]["auth_symbols_json"]) == ["@PreAuthorize('ROLE_ADMIN')"]


def test_scip_resolves_cross_file_path_constant(tmp_path: Path) -> None:
    """Decorator referencing imported API_PREFIX constant resolves concrete path."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.py").write_text('API_PREFIX = "/api/v2"\n')
    (repo / "routes.py").write_text(
        "from config import API_PREFIX\n"
        "\n"
        '@app.get(f"{API_PREFIX}/users")\n'
        "def list_users():\n"
        "    return []\n"
        "\n"
        '@app.post(API_PREFIX + "/items")\n'
        "def create_item():\n"
        "    return {}\n"
    )

    symbols = [
        {
            "fqname": "config.API_PREFIX",
            "name": "API_PREFIX",
            "kind": "variable",
            "file_path": "config.py",
            "start_line": 1,
            "end_line": 1,
        }
    ]
    references = [
        {
            "file_path": "routes.py",
            "line": 3,
            "symbol_fqname": "config.API_PREFIX",
            "ref_kind": "read",
        },
        {
            "file_path": "routes.py",
            "line": 7,
            "symbol_fqname": "config.API_PREFIX",
            "ref_kind": "read",
        },
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "list_users",
            "method": "GET",
            "route_or_trigger": "{API_PREFIX}/users",
            "file_path": "routes.py",
            "line": 4,
            "symbol_fqname": "routes.list_users",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "create_item",
            "method": "POST",
            "route_or_trigger": "/items",
            "file_path": "routes.py",
            "line": 8,
            "symbol_fqname": "routes.create_item",
            "auth_symbols_json": "[]",
        },
    ]

    enriched = enrich_scip_entrypoints(
        entrypoints,
        symbols=symbols,
        references=references,
        symbol_relations=[],
        unit_root=repo,
    )
    assert enriched[0]["route_or_trigger"] == "/api/v2/users"
    assert enriched[1]["route_or_trigger"] == "/api/v2/items"


def test_scip_propagates_cross_file_router_mount_prefix(tmp_path: Path) -> None:
    """Cross-file router mount prepends prefix without duplicating already-prefixed routes."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from users import users_router\napp.include_router(users_router, prefix='/api')\n"
    )
    (repo / "users.py").write_text(
        "users_router = APIRouter()\n"
        "@users_router.get('/list')\n"
        "def list_users(): pass\n"
        "@users_router.get('/api/health')\n"
        "def health(): pass\n"
    )

    symbols = [
        {
            "fqname": "users.users_router",
            "name": "users_router",
            "kind": "variable",
            "file_path": "users.py",
            "start_line": 1,
            "end_line": 1,
        }
    ]
    references = [
        {
            "file_path": "app.py",
            "line": 2,
            "symbol_fqname": "users.users_router",
            "ref_kind": "read",
        }
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "list_users",
            "method": "GET",
            "route_or_trigger": "/list",
            "file_path": "users.py",
            "line": 3,
            "symbol_fqname": "users.list_users",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "health",
            "method": "GET",
            "route_or_trigger": "/api/health",
            "file_path": "users.py",
            "line": 5,
            "symbol_fqname": "users.health",
            "auth_symbols_json": "[]",
        },
    ]

    enriched = enrich_scip_entrypoints(
        entrypoints,
        symbols=symbols,
        references=references,
        symbol_relations=[],
        unit_root=repo,
    )
    assert enriched[0]["route_or_trigger"] == "/api/list"
    assert enriched[1]["route_or_trigger"] == "/api/health"


def test_scip_enrichment_preserves_tier2_parity_and_determinism(tmp_path: Path) -> None:
    """Empty/unmatched SCIP relations leave Tier-2 entrypoints unchanged and byte-identical."""
    tier2_eps = [
        {
            "kind": "http",
            "name": "ping",
            "method": "GET",
            "route_or_trigger": "/ping",
            "file_path": "app.py",
            "line": 3,
            "symbol_fqname": "app.ping",
            "auth_symbols_json": "[]",
        }
    ]
    out1 = enrich_scip_entrypoints(
        tier2_eps,
        symbols=[],
        references=[],
        symbol_relations=[
            {
                "source_fqname": "other.Impl",
                "target_fqname": "other.Base",
                "kind": "implements",
            }
        ],
        unit_root=tmp_path,
    )
    out2 = enrich_scip_entrypoints(
        tier2_eps,
        symbols=[],
        references=[],
        symbol_relations=[],
        unit_root=tmp_path,
    )
    assert json.dumps(out1, sort_keys=True) == json.dumps(tier2_eps, sort_keys=True)
    assert json.dumps(out2, sort_keys=True) == json.dumps(tier2_eps, sort_keys=True)


def test_scip_inherited_route_survives_rule_purge_and_openapi_index(tmp_path: Path) -> None:
    """SCIP entrypoints survive purge_rule_entrypoints and register as plugin HTTP routes."""
    from arch_indexer.core.spec_openapi import OpenAPIRouteSource
    from arch_indexer.core.store import IndexStore

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "openapi.yaml").write_text(
        "openapi: '3.0.0'\n"
        "info:\n"
        "  title: Users\n"
        "  version: '1.0'\n"
        "paths:\n"
        "  /users/{id}:\n"
        "    get:\n"
        "      responses:\n"
        "        '200':\n"
        "          description: ok\n"
    )
    impl_file = repo / "UsersController.java"
    impl_file.write_text("class UsersController {}\n")

    db_path = tmp_path / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_unit_data(
            unit_id="java-unit",
            files=[
                {
                    "path": "UsersController.java",
                    "language": "java",
                    "sha256": "deadbeef",
                    "line_count": 1,
                    "module": "com.acme",
                    "tier": "tier1",
                }
            ],
            symbols=[],
            references=[],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "getUser",
                    "method": "GET",
                    "route_or_trigger": "/users/{id}",
                    "file_path": "UsersController.java",
                    "line": 3,
                    "symbol_fqname": "com.acme.UsersController.getUser",
                    "auth_symbols_json": "[]",
                    "confidence": "exact",
                    "rule_id": "scip:inherited_route",
                },
                {
                    "kind": "http",
                    "name": "ruleEp",
                    "method": "GET",
                    "route_or_trigger": "/rule-only",
                    "file_path": "UsersController.java",
                    "line": 4,
                    "symbol_fqname": "com.acme.UsersController.ruleEp",
                    "auth_symbols_json": "[]",
                    "confidence": "heuristic",
                    "rule_id": "builtin:custom-rule",
                },
            ],
        )

        purged = store.purge_rule_entrypoints()
        assert purged == 1
        remaining = store.get_entrypoint_records()
        assert len(remaining) == 1
        assert remaining[0]["rule_id"] == "scip:inherited_route"

        unit = IndexUnit(
            unit_id="java-unit",
            name="acme",
            language="java",
            root_dir=repo,
            files=[impl_file],
        )
        openapi_routes = OpenAPIRouteSource().extract_routes(repo, store.conn, [unit])
        assert len(openapi_routes) == 1
        assert openapi_routes[0]["route_or_trigger"] == "/users/{id}"
    finally:
        store.close()


def test_scip_multiple_inherited_auth_guards_merge_without_index_error() -> None:
    """Two base methods propagating the same route with distinct auth guards merge cleanly."""
    symbols = [
        {
            "fqname": "com.acme.BaseA",
            "name": "BaseA",
            "kind": "interface",
            "file_path": "BaseA.java",
            "start_line": 1,
        },
        {
            "fqname": "com.acme.BaseA.getUser",
            "name": "getUser",
            "kind": "method",
            "parent_fqname": "com.acme.BaseA",
            "file_path": "BaseA.java",
            "start_line": 2,
        },
        {
            "fqname": "com.acme.BaseB",
            "name": "BaseB",
            "kind": "interface",
            "file_path": "BaseB.java",
            "start_line": 1,
        },
        {
            "fqname": "com.acme.BaseB.getUser",
            "name": "getUser",
            "kind": "method",
            "parent_fqname": "com.acme.BaseB",
            "file_path": "BaseB.java",
            "start_line": 2,
        },
        {
            "fqname": "com.acme.Impl",
            "name": "Impl",
            "kind": "class",
            "file_path": "Impl.java",
            "start_line": 1,
        },
        {
            "fqname": "com.acme.Impl.getUser",
            "name": "getUser",
            "kind": "method",
            "parent_fqname": "com.acme.Impl",
            "file_path": "Impl.java",
            "start_line": 3,
        },
    ]
    relations = [
        {"source_fqname": "com.acme.Impl", "target_fqname": "com.acme.BaseA", "kind": "implements"},
        {"source_fqname": "com.acme.Impl", "target_fqname": "com.acme.BaseB", "kind": "implements"},
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "getUser",
            "method": "GET",
            "route_or_trigger": "/users/{id}",
            "file_path": "BaseA.java",
            "line": 2,
            "symbol_fqname": "com.acme.BaseA.getUser",
            "auth_symbols_json": json.dumps(["ROLE_A"]),
        },
        {
            "kind": "http",
            "name": "getUser",
            "method": "GET",
            "route_or_trigger": "/users/{id}",
            "file_path": "BaseB.java",
            "line": 2,
            "symbol_fqname": "com.acme.BaseB.getUser",
            "auth_symbols_json": json.dumps(["ROLE_B"]),
        },
    ]

    enriched = enrich_scip_entrypoints(
        entrypoints,
        symbols=symbols,
        references=[],
        symbol_relations=relations,
    )
    impl_eps = [ep for ep in enriched if ep["symbol_fqname"] == "com.acme.Impl.getUser"]
    assert len(impl_eps) == 1
    assert json.loads(impl_eps[0]["auth_symbols_json"]) == ["ROLE_A", "ROLE_B"]


def test_scip_constant_path_window_does_not_corrupt_neighbor_or_body_routes(tmp_path: Path) -> None:
    """Neighboring decorator and handler body constants do not rewrite unrelated routes."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.py").write_text('API_PREFIX = "/api/v2"\n')
    (repo / "routes.py").write_text(
        "from config import API_PREFIX\n"
        "\n"
        '@app.get(f"{API_PREFIX}/users")\n'
        "def list_users():\n"
        "    return []\n"
        '@app.get("/health")\n'
        "def health():\n"
        '    return API_PREFIX + "/ok"\n'
    )

    symbols = [
        {
            "fqname": "config.API_PREFIX",
            "name": "API_PREFIX",
            "kind": "variable",
            "file_path": "config.py",
            "start_line": 1,
            "end_line": 1,
        }
    ]
    references = [
        {
            "file_path": "routes.py",
            "line": 3,
            "symbol_fqname": "config.API_PREFIX",
            "ref_kind": "read",
        },
        {
            "file_path": "routes.py",
            "line": 8,
            "symbol_fqname": "config.API_PREFIX",
            "ref_kind": "read",
        },
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "list_users",
            "method": "GET",
            "route_or_trigger": "{API_PREFIX}/users",
            "file_path": "routes.py",
            "line": 4,
            "symbol_fqname": "routes.list_users",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "health",
            "method": "GET",
            "route_or_trigger": "/health",
            "file_path": "routes.py",
            "line": 7,
            "symbol_fqname": "routes.health",
            "auth_symbols_json": "[]",
        },
    ]

    enriched = enrich_scip_entrypoints(
        entrypoints,
        symbols=symbols,
        references=references,
        symbol_relations=[],
        unit_root=repo,
    )
    assert enriched[0]["route_or_trigger"] == "/api/v2/users"
    assert enriched[1]["route_or_trigger"] == "/health"


def test_scip_router_mount_respects_column_span_exact_name_and_router_scope(tmp_path: Path) -> None:
    """Router mount prefixing matches argument span + exact symbol and scopes to mounted router."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from core import router\n"
        "import users\n"
        "from routers import admin_router\n"
        'router.include_router(users.router, prefix="/users")\n'
        'router.include_router(admin_router, prefix="/admin")\n'
        'app.use("/api", r)\n'
    )
    (repo / "core.py").write_text(
        'router = APIRouter()\n@router.get("/status")\ndef status(): pass\n'
    )
    (repo / "users.py").write_text(
        'router = APIRouter()\n@router.get("/list")\ndef list_users(): pass\n'
    )
    (repo / "routers.py").write_text(
        "admin_router = APIRouter()\n"
        "public_router = APIRouter()\n"
        '@admin_router.get("/stats")\n'
        "def admin_stats(): pass\n"
        '@public_router.get("/health")\n'
        "def health(): pass\n"
    )
    (repo / "other.py").write_text(
        'service_registry = object()\n@other.get("/ping")\ndef ping(): pass\n'
    )

    symbols = [
        {
            "fqname": "core.router",
            "name": "router",
            "kind": "variable",
            "file_path": "core.py",
            "start_line": 1,
            "end_line": 1,
        },
        {
            "fqname": "users.router",
            "name": "router",
            "kind": "variable",
            "file_path": "users.py",
            "start_line": 1,
            "end_line": 1,
        },
        {
            "fqname": "routers.admin_router",
            "name": "admin_router",
            "kind": "variable",
            "file_path": "routers.py",
            "start_line": 1,
            "end_line": 1,
        },
        {
            "fqname": "other.service_registry",
            "name": "service_registry",
            "kind": "variable",
            "file_path": "other.py",
            "start_line": 1,
            "end_line": 1,
        },
    ]
    references = [
        {
            "file_path": "app.py",
            "line": 4,
            "col": 0,
            "symbol_fqname": "core.router",
            "ref_kind": "read",
        },
        {
            "file_path": "app.py",
            "line": 4,
            "col": 28,
            "symbol_fqname": "users.router",
            "ref_kind": "read",
        },
        {
            "file_path": "app.py",
            "line": 5,
            "col": 0,
            "symbol_fqname": "core.router",
            "ref_kind": "read",
        },
        {
            "file_path": "app.py",
            "line": 5,
            "col": 22,
            "symbol_fqname": "routers.admin_router",
            "ref_kind": "read",
        },
        {
            "file_path": "app.py",
            "line": 6,
            "col": 16,
            "symbol_fqname": "other.service_registry",
            "ref_kind": "read",
        },
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "status",
            "method": "GET",
            "route_or_trigger": "/status",
            "file_path": "core.py",
            "line": 3,
            "symbol_fqname": "core.status",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "list_users",
            "method": "GET",
            "route_or_trigger": "/list",
            "file_path": "users.py",
            "line": 3,
            "symbol_fqname": "users.list_users",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "admin_stats",
            "method": "GET",
            "route_or_trigger": "/stats",
            "file_path": "routers.py",
            "line": 4,
            "symbol_fqname": "routers.admin_stats",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "health",
            "method": "GET",
            "route_or_trigger": "/health",
            "file_path": "routers.py",
            "line": 6,
            "symbol_fqname": "routers.health",
            "auth_symbols_json": "[]",
        },
        {
            "kind": "http",
            "name": "ping",
            "method": "GET",
            "route_or_trigger": "/ping",
            "file_path": "other.py",
            "line": 3,
            "symbol_fqname": "other.ping",
            "auth_symbols_json": "[]",
        },
    ]

    enriched = enrich_scip_entrypoints(
        entrypoints,
        symbols=symbols,
        references=references,
        symbol_relations=[],
        unit_root=repo,
    )
    by_name = {ep["name"]: ep["route_or_trigger"] for ep in enriched}
    assert by_name["status"] == "/status"
    assert by_name["list_users"] == "/users/list"
    assert by_name["admin_stats"] == "/admin/stats"
    assert by_name["health"] == "/health"
    assert by_name["ping"] == "/ping"


def test_const_assign_re_rejects_pathological_lines_quickly() -> None:
    """Pathological lines (repeated modifiers/identifiers or trailing spaces) must not backtrack."""
    import time

    adversarial_lines = [
        "public " * 5000 + "FOO",
        "foo " * 5000 + "bar",
        "a = 'x'" + " " * 20000 + "!",
    ]
    for line in adversarial_lines:
        start = time.perf_counter()
        assert _CONST_ASSIGN_RE.match(line) is None
        elapsed = time.perf_counter() - start
        assert elapsed < 0.5, f"Regex took {elapsed:.3f}s on adversarial line"


def test_const_assign_re_matches_existing_forms(tmp_path: Path) -> None:
    """Existing constant assignment forms across languages still match."""
    cases = [
        ('API_PREFIX = "/api"', "API_PREFIX", "/api"),
        ('API_PREFIX: str = "/api"', "API_PREFIX", "/api"),
        ('export const API_PREFIX = "/api";', "API_PREFIX", "/api"),
        ("export const API_PREFIX: string = '/v1'; // comment", "API_PREFIX", "/v1"),
        ('public static final String PATH = "/users";', "PATH", "/users"),
        ("private readonly path: string = `/items` # comment", "path", "/items"),
        ('List<String> ROUTES = "/r"', "ROUTES", "/r"),
        ('val PREFIX = "/k"', "PREFIX", "/k"),
        ('const API_PREFIX: &str = "/rust";', "API_PREFIX", "/rust"),
        ('const val = "/api"', "val", "/api"),
        ('export const val = "/api";', "val", "/api"),
        ('export = "/api"', "export", "/api"),
        ('const val : string = "/api"', "val", "/api"),
        ('val = "/api"', "val", "/api"),
        ('public String = "/api"', "String", "/api"),
    ]
    for line, expected_name, expected_val in cases:
        m = _CONST_ASSIGN_RE.match(line)
        assert m is not None, f"Expected match for: {line}"
        assert m.group(1) == expected_name
        assert m.group(3) == expected_val

    # Verify _read_static_string_constant skips oversized lines without hanging.
    long_file = tmp_path / "Const.ts"
    long_file.write_text("export const PREFIX = '/ok';\n" + ("public " * 2000) + "\n")
    sym_ok = {"file_path": "Const.ts", "name": "PREFIX", "start_line": 1, "end_line": 1}
    sym_long = {"file_path": "Const.ts", "name": "FOO", "start_line": 2, "end_line": 2}
    cache: dict[str, list[str]] = {}
    assert _read_static_string_constant(tmp_path, sym_ok, cache) == "/ok"
    assert _read_static_string_constant(tmp_path, sym_long, cache) is None
