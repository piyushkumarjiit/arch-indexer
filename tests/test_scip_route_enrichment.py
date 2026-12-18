# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for deterministic Tier-1 SCIP route enrichment (scip_routes.py)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer import scip_pb2
from arch_indexer.plugins.base import IndexingTier, IndexResult, IndexUnit
from arch_indexer.plugins.scip import ingest_scip
from arch_indexer.plugins.scip_routes import enrich_scip_entrypoints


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
