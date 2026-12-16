"""Tests for OpenAPI RouteSource, structural handler linking, unit-scoped dedup, and edit-equiv."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.spec_openapi import (
    OpenAPIRouteSource,
    _find_line,
    canonical_route_path,
    compose_route_path,
    deduplicate_route_entrypoints,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_and_read(
    repo: Path, cache_dir: Path, *, force_full: bool = True
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    run_index(repo, offline=True, force_full=force_full, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    store = IndexStore(paths.index_db)
    try:
        eps = store.get_entrypoint_records()
    finally:
        store.close()
    return graph, eps


def _normalize_graph(graph: dict[str, Any]) -> dict[str, Any]:
    out = dict(graph)
    out.pop("generated_at", None)
    out.pop("timings", None)
    if isinstance(out.get("metadata"), dict):
        meta = dict(out["metadata"])
        meta.pop("generated_at", None)
        meta.pop("phase_timings", None)
        out["metadata"] = meta
    return out


# ---------------------------------------------------------------------------
# Unit tests: canonical_route_path, compose_route_path, _find_line (Req Test 6)
# ---------------------------------------------------------------------------


def test_canonical_and_compose_route_path() -> None:
    assert canonical_route_path("/api/v1/{name=memos/*}") == "/api/v1/memos/{param}"
    assert canonical_route_path("/pets/{petId}") == "/pets/{param}"
    assert canonical_route_path("/pets/:petId?active=1#top") == "/pets/{param}"
    assert canonical_route_path("/pets/<int:id>") == "/pets/{param}"

    assert compose_route_path("/api", "/pets") == "/api/pets"
    assert compose_route_path("/api", "/api/pets") == "/api/pets"
    assert compose_route_path("/api/", "/api") == "/api"
    assert compose_route_path("", "/pets") == "/pets"


def test_find_line_whole_key_anchored_yaml_and_json() -> None:
    """Req Test (6): whole-key _find_line (getUsers vs getUser, /users vs /users/{id})."""
    yaml_spec = "\n".join(
        [
            "openapi: 3.0.3",
            "info: {title: Demo, version: '1.0'}",
            "paths:",
            "  /users/{id}:",
            "    get:",
            "      operationId: getUsers",
            "  /users:",
            "    get:",
            "      operationId: getUser",
        ]
    )
    assert _find_line(yaml_spec, "/users/{id}", "getUsers") == 6
    assert _find_line(yaml_spec, "/users", "getUser") == 9
    assert _find_line(yaml_spec, "/users/{id}", None) == 4
    assert _find_line(yaml_spec, "/users", None) == 7

    json_spec = "\n".join(
        [
            "{",
            '  "openapi": "3.0.3",',
            '  "paths": {',
            '    "/users/{id}": {',
            '      "get": {',
            '        "operationId": "getUsers"',
            "      }",
            "    },",
            '    "/users": {',
            '      "get": {',
            '        "operationId": "getUser"',
            "      }",
            "    }",
            "  }",
            "}",
        ]
    )
    assert _find_line(json_spec, "/users/{id}", "getUsers") == 6
    assert _find_line(json_spec, "/users", "getUser") == 11
    assert _find_line(json_spec, "/users/{id}", None) == 4
    assert _find_line(json_spec, "/users", None) == 9


# ---------------------------------------------------------------------------
# Req Test (1): Spring interfaceOnly @RestController + implements *Api
# ---------------------------------------------------------------------------


def test_spring_interface_only_controller_prefix_and_linking(tmp_path: Path) -> None:
    """Req Test (1): Spring interfaceOnly @RestController + implements *Api prefix/linking."""
    repo = tmp_path / "petclinic"
    _write(
        repo / "src/main/resources/openapi.yml",
        """openapi: 3.0.3
info:
  title: Petclinic
  version: 1.0.0
servers:
  - url: http://localhost:9966/petclinic/api
paths:
  /pets:
    get:
      operationId: listPets
  /api/pets/{petId}:
    get:
      operationId: getPetById
  /status:
    get:
      operationId: unlinkedStatus
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsApi.java",
        """package com.example;
public interface PetsApi {
    String listPets();
    String getPetById(String petId);
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsController.java",
        """package com.example;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class PetsController implements PetsApi {
    @Override
    public String listPets() {
        return "pets";
    }

    @Override
    public String getPetById(String petId) {
        return petId;
    }
}
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    openapi_eps = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in eps
        if ep.get("rule_id") == "route_source:openapi"
    }
    assert ("GET", "/api/pets") in openapi_eps
    assert openapi_eps[("GET", "/api/pets")]["symbol_fqname"].endswith("PetsController.listPets")
    assert openapi_eps[("GET", "/api/pets")]["confidence"] == "exact"

    # Already prefixed with /api -> must NOT double-prefix to /api/api/pets/{petId}.
    assert ("GET", "/api/pets/{petId}") in openapi_eps
    assert openapi_eps[("GET", "/api/pets/{petId}")]["symbol_fqname"].endswith(
        "PetsController.getPetById"
    )
    assert openapi_eps[("GET", "/api/pets/{petId}")]["confidence"] == "exact"

    # Unlinked sibling ignores absolute servers[0].url and gets confidence="heuristic".
    assert ("GET", "/status") in openapi_eps
    assert openapi_eps[("GET", "/status")]["symbol_fqname"] is None
    assert openapi_eps[("GET", "/status")]["confidence"] == "heuristic"


@pytest.mark.parametrize(
    ("mapping", "expected_route"),
    [
        ("${openapi.petstore.base-path:/v2}", "/v2/pet"),
        ("${openapi.petstore.base-path}", "/pet"),
    ],
)
def test_spring_property_placeholder_base_path_resolves_to_default(
    tmp_path: Path, mapping: str, expected_route: str
) -> None:
    """openapi-generator's spring generator emits ${key:default} in @RequestMapping;
    Spring resolves it to the default, and an unresolvable key contributes no prefix."""
    repo = tmp_path / "petstore"
    _write(
        repo / "src/main/resources/openapi.yml",
        """openapi: 3.0.3
info:
  title: Petstore
  version: 1.0.0
paths:
  /pet:
    get:
      operationId: listPets
""",
    )
    _write(
        repo / "src/main/java/com/example/PetApi.java",
        """package com.example;
public interface PetApi {
    String listPets();
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetApiController.java",
        f"""package com.example;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("{mapping}")
public class PetApiController implements PetApi {{
    @Override
    public String listPets() {{
        return "pets";
    }}
}}
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    routes = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in eps
        if ep.get("rule_id") == "route_source:openapi"
    }
    assert set(routes) == {("GET", expected_route)}
    assert routes[("GET", expected_route)]["symbol_fqname"].endswith("PetApiController.listPets")


# ---------------------------------------------------------------------------
# Req Test (2): Express/JS with x-eov-operation-handler or dotted operationId
# ---------------------------------------------------------------------------


def test_express_js_extension_and_dotted_operation_id_with_relative_servers(tmp_path: Path) -> None:
    """Req Test (2): Express/JS extension or dotted operationId + relative servers."""
    repo = tmp_path / "express-app"
    _write(
        repo / "package.json",
        json.dumps({"name": "express-app", "version": "1.0.0", "dependencies": {"express": "4"}}),
    )
    _write(
        repo / "handlers/users.js",
        """export function listUsers(req, res) {
    return res.json([]);
}
export function getUser(req, res) {
    return res.json({ id: req.params.id });
}
""",
    )
    _write(
        repo / "openapi.yaml",
        """openapi: 3.0.3
info:
  title: Users API
  version: 1.0.0
servers:
  - url: /v1
paths:
  /users:
    get:
      operationId: listUsers
      x-eov-operation-handler: handlers/users
  /users/{id}:
    get:
      operationId: handlers.users.getUser
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    by_route = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in eps
        if ep.get("rule_id") == "route_source:openapi"
    }
    assert ("GET", "/v1/users") in by_route
    assert by_route[("GET", "/v1/users")]["symbol_fqname"].endswith("listUsers")
    assert by_route[("GET", "/v1/users")]["confidence"] == "exact"

    assert ("GET", "/v1/users/{id}") in by_route
    assert by_route[("GET", "/v1/users/{id}")]["symbol_fqname"].endswith("getUser")
    assert by_route[("GET", "/v1/users/{id}")]["confidence"] == "exact"


def test_extension_hint_links_only_the_named_module_and_never_guesses(tmp_path: Path) -> None:
    """express-openapi-validator resolves ``x-eov-operation-handler: handlers/pets`` to the
    module file ``<operationHandlers>/handlers/pets.js``, so a same-named export in another
    file is not the handler; when the hint names two files equally, nothing is linked."""
    repo = tmp_path / "eov-app"
    _write(
        repo / "package.json",
        json.dumps({"name": "eov-app", "version": "1.0.0", "dependencies": {"express": "4"}}),
    )
    for rel in ("src/db/pets.js", "src/handlers/pets.js", "src/handlers/pets-legacy.js"):
        _write(
            repo / rel,
            """export function listPets(req, res) {
    return [];
}
export function countPets(req, res) {
    return 0;
}
""",
        )
    _write(
        repo / "src/admin/stats.js",
        """export function countPets(req, res) {
    return 0;
}
""",
    )
    _write(
        repo / "src/public/stats.js",
        """export function countPets(req, res) {
    return 0;
}
""",
    )
    _write(
        repo / "openapi.yaml",
        """openapi: 3.0.3
info:
  title: Pets
  version: 1.0.0
paths:
  /pets:
    get:
      operationId: listPets
      x-eov-operation-handler: handlers/pets
  /pets/count:
    get:
      operationId: countPets
      x-eov-operation-handler: stats
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    routes = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in eps
        if ep.get("rule_id") == "route_source:openapi"
    }
    listed = routes[("GET", "/pets")]
    assert listed["symbol_fqname"] is not None
    assert "handlers" in listed["symbol_fqname"]
    assert "legacy" not in listed["symbol_fqname"]
    assert listed["confidence"] == "exact"

    counted = routes[("GET", "/pets/count")]
    assert counted["symbol_fqname"] is None
    assert counted["confidence"] == "heuristic"


def test_two_controller_classes_with_same_operation_keep_spec_linked(tmp_path: Path) -> None:
    """oapi-codegen strict mode generates a ``strictHandler`` implementing ``ServerInterface``
    next to the user's server implementing ``StrictServerInterface``; both define every
    operation. Both are server handlers, so the spec must stay active and link the operation
    rather than being skipped as client-only."""
    repo = tmp_path / "strict-server"
    _write(
        repo / "api/openapi.yaml",
        """openapi: 3.0.3
info:
  title: Pets
  version: 1.0.0
paths:
  /pets:
    get:
      operationId: findPets
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsServerInterface.java",
        """package com.example;
public interface PetsServerInterface {
    String findPets();
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsStrictServerInterface.java",
        """package com.example;
public interface PetsStrictServerInterface {
    String findPets();
}
""",
    )
    _write(
        repo / "src/main/java/com/example/StrictHandler.java",
        """package com.example;
public class StrictHandler implements PetsServerInterface {
    private final PetsStrictServerInterface ssi;
    public StrictHandler(PetsStrictServerInterface ssi) {
        this.ssi = ssi;
    }
    public String findPets() {
        return ssi.findPets();
    }
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetServer.java",
        """package com.example;
public class PetServer implements PetsStrictServerInterface {
    public String findPets() {
        return "pets";
    }
}
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    routes = [ep for ep in eps if ep.get("rule_id") == "route_source:openapi"]
    assert len(routes) == 1
    assert routes[0]["method"] == "GET"
    assert routes[0]["route_or_trigger"] == "/pets"
    assert routes[0]["symbol_fqname"] in {
        "com.example.StrictHandler.findPets",
        "com.example.PetServer.findPets",
    }
    assert routes[0]["confidence"] == "exact"


# ---------------------------------------------------------------------------
# Req Test (3): Client-only SDK with axios + bare-name wrapper -> 0 routes + log
# ---------------------------------------------------------------------------


def test_client_only_sdk_with_bare_name_wrapper_emits_zero_routes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Req Test (3): client-only SDK with axios + bare-name fetchOrders() -> 0 routes + log line."""
    repo = tmp_path / "client-sdk"
    _write(
        repo / "package.json",
        json.dumps({"name": "orders-sdk", "version": "1.0.0", "dependencies": {"axios": "1.7.0"}}),
    )
    _write(
        repo / "src/orders.js",
        """import axios from "axios";
export function fetchOrders() {
    return axios.get("https://api.example.com/orders");
}
export class OrderClient {
    fetchOrders() {
        return axios.get("https://api.example.com/orders");
    }
}
""",
    )
    _write(
        repo / "openapi.yaml",
        """openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: https://api.example.com
paths:
  /orders:
    get:
      operationId: fetchOrders
""",
    )

    with caplog.at_level(logging.INFO, logger="arch_indexer.core.spec_openapi"):
        _, eps = _index_and_read(repo, tmp_path / "cache")

    openapi_eps = [ep for ep in eps if ep.get("rule_id") == "route_source:openapi"]
    assert openapi_eps == []
    assert any(
        "spec_openapi: skipped openapi.yaml (no_verified_server_handler)" in rec.message
        for rec in caplog.records
    )


def test_client_resource_handlers_link_but_client_classes_stay_excluded(tmp_path: Path) -> None:
    """A server controller for a 'client' resource is a real handler; only client/stub
    classes (``*Client``, ``*Stub``) are excluded from linking."""
    repo = tmp_path / "clients"
    _write(
        repo / "src/main/resources/openapi.yml",
        """openapi: 3.0.3
info:
  title: Clients
  version: 1.0.0
paths:
  /clients:
    get:
      operationId: listClients
    post:
      operationId: createClient
  /clients/{id}:
    get:
      operationId: getClient
  /pets:
    get:
      operationId: listPets
""",
    )
    _write(
        repo / "src/main/java/com/example/ClientsApi.java",
        """package com.example;
public interface ClientsApi {
    String listClients();
    String createClient();
    String getClient(String id);
}
""",
    )
    _write(
        repo / "src/main/java/com/example/ClientsController.java",
        """package com.example;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ClientsController implements ClientsApi {
    @Override
    public String listClients() {
        return "all";
    }

    @Override
    public String createClient() {
        return "new";
    }

    @Override
    public String getClient(String id) {
        return id;
    }
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsApi.java",
        """package com.example;
public interface PetsApi {
    String listPets();
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsApiClient.java",
        """package com.example;
public class PetsApiClient implements PetsApi {
    public String listPets() {
        return "remote";
    }
}
""",
    )
    _write(
        repo / "src/main/java/com/example/PetsStub.java",
        """package com.example;
public class PetsStub implements PetsApi {
    public String listPets() {
        return "stub";
    }
}
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    routes = {
        (ep["method"], ep["route_or_trigger"]): ep
        for ep in eps
        if ep.get("rule_id") == "route_source:openapi"
    }
    for key, handler in (
        (("GET", "/clients"), "ClientsController.listClients"),
        (("POST", "/clients"), "ClientsController.createClient"),
        (("GET", "/clients/{id}"), "ClientsController.getClient"),
    ):
        assert routes[key]["symbol_fqname"].endswith(handler)
        assert routes[key]["confidence"] == "exact"
    assert routes[("GET", "/pets")]["symbol_fqname"] is None
    assert routes[("GET", "/pets")]["confidence"] == "heuristic"


# ---------------------------------------------------------------------------
# Req Test (4): Monorepo with two services both declaring GET /health
# ---------------------------------------------------------------------------


def test_monorepo_two_services_both_emit_health_no_cross_service_link(tmp_path: Path) -> None:
    """Req Test (4): monorepo with two services declaring GET /health, no cross-link."""
    repo = tmp_path / "monorepo"
    for svc in ("service-a", "service-b"):
        _write(repo / f"{svc}/tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}')
        _write(
            repo / f"{svc}/src/health.ts",
            """export function getHealth() {
    return { ok: true };
}
""",
        )
    _write(
        repo / "service-a/src/only_a.ts",
        """export function onlyInA() {
    return { a: 1 };
}
""",
    )
    _write(
        repo / "service-a/openapi.yaml",
        """openapi: 3.0.3
info: {title: Service A, version: '1.0'}
paths:
  /health:
    get:
      operationId: getHealth
      x-eov-operation-handler: src/health
  /only-a:
    get:
      operationId: onlyInA
      x-eov-operation-handler: src/only_a
""",
    )
    _write(
        repo / "service-b/openapi.yaml",
        """openapi: 3.0.3
info: {title: Service B, version: '1.0'}
paths:
  /health:
    get:
      operationId: getHealth
      x-eov-operation-handler: src/health
  /cross:
    get:
      operationId: onlyInA
      x-eov-operation-handler: src/only_a
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    openapi_eps = [ep for ep in eps if ep.get("rule_id") == "route_source:openapi"]
    health_eps = [
        ep for ep in openapi_eps if ep["method"] == "GET" and ep["route_or_trigger"] == "/health"
    ]
    assert len(health_eps) == 2
    by_spec = {ep["file_path"]: ep for ep in health_eps}
    assert "service-a" in by_spec["service-a/openapi.yaml"]["symbol_fqname"]
    assert "service-b" in by_spec["service-b/openapi.yaml"]["symbol_fqname"]

    # Service B's /cross MUST NOT link across to service-a's onlyInA.
    cross_eps = [ep for ep in openapi_eps if ep["route_or_trigger"] == "/cross"]
    assert len(cross_eps) == 1
    assert cross_eps[0]["symbol_fqname"] is None
    assert cross_eps[0]["confidence"] == "heuristic"


# ---------------------------------------------------------------------------
# Req Test (5): docs/openapi.json (with docs/requirements.txt) linked to root handler
# ---------------------------------------------------------------------------


def test_docs_openapi_linked_to_root_handler_dedups_against_plugin_route(tmp_path: Path) -> None:
    """Req Test (5): docs/openapi.json (with docs/requirements.txt) dedups vs plugin route."""
    repo = tmp_path / "docs-repo"
    _write(repo / "docs/requirements.txt", "sphinx==7.2.0\n")
    _write(
        repo / "app.py",
        """from fastapi import FastAPI
app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int):
    return {"id": item_id}
""",
    )
    _write(
        repo / "docs/openapi.json",
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Items", "version": "1.0"},
                "paths": {
                    "/items/{item_id}": {
                        "get": {
                            "operationId": "app.get_item",
                        }
                    },
                    "/items": {
                        "post": {
                            "operationId": "create_item",
                        }
                    },
                },
            }
        ),
    )

    _, eps = _index_and_read(repo, tmp_path / "cache")
    get_item_eps = [
        ep
        for ep in eps
        if ep["kind"] == "http"
        and ep["method"] == "GET"
        and canonical_route_path(ep["route_or_trigger"]) == "/items/{param}"
    ]
    # Root plugin route has symbol_fqname -> takes precedence, zero duplicate!
    assert len(get_item_eps) == 1
    assert get_item_eps[0]["rule_id"] is None
    assert get_item_eps[0]["file_path"] == "app.py"

    # Unlinked sibling POST /items from active spec IS emitted as heuristic.
    post_items = [
        ep
        for ep in eps
        if ep.get("rule_id") == "route_source:openapi"
        and ep["method"] == "POST"
        and ep["route_or_trigger"] == "/items"
    ]
    assert len(post_items) == 1
    assert post_items[0]["confidence"] == "heuristic"


def test_dedup_never_mutates_persisted_plugin_row_and_signal4_corroboration(tmp_path: Path) -> None:
    """Verify no SQLite UPDATE on rule_id IS NULL rows + Signal 4 corroboration activation."""
    db_path = tmp_path / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_unit_data(
            files=[
                {
                    "path": "server.js",
                    "language": "typescript",
                    "sha256": "a" * 64,
                    "line_count": 10,
                    "module": "server",
                    "tier": "tree-sitter",
                    "unit_id": "typescript:root",
                }
            ],
            symbols=[
                {
                    "fqname": "server.listWidgets",
                    "name": "listWidgets",
                    "kind": "function",
                    "file_path": "server.js",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "b" * 64,
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "GET /widgets",
                    "method": "GET",
                    "route_or_trigger": "/widgets",
                    "file_path": "server.js",
                    "line": 5,
                    "symbol_fqname": None,
                    "rule_id": None,
                }
            ],
        )
        # Case A: dedup supplies linked RouteSource row without SQLite UPDATE.
        existing = store.get_entrypoint_records()
        unit = IndexUnit(
            unit_id="typescript:root",
            name="root",
            language="typescript",
            root_dir=tmp_path,
            files=[tmp_path / "server.js"],
        )
        linked_cand = [
            {
                "kind": "http",
                "name": "listWidgets",
                "method": "GET",
                "route_or_trigger": "/widgets",
                "file_path": "openapi.yaml",
                "line": 6,
                "symbol_fqname": "server.listWidgets",
                "confidence": "exact",
                "rule_id": "route_source:openapi",
            }
        ]
        to_insert = deduplicate_route_entrypoints(
            existing, linked_cand, repo_root=tmp_path, conn=store.conn, units=[unit]
        )
        assert len(to_insert) == 1
        assert to_insert[0]["rule_id"] == "route_source:openapi"
        assert to_insert[0]["symbol_fqname"] == "server.listWidgets"
        # Persisted plugin row remains completely untouched (symbol_fqname still NULL).
        row = store.conn.execute(
            "SELECT symbol_fqname FROM entrypoints WHERE rule_id IS NULL"
        ).fetchone()
        assert row is not None and row[0] is None

        # Case B: Signal 4 corroboration activates a spec with zero operationId links.
        _write(
            tmp_path / "openapi.yaml",
            """openapi: 3.0.3
info: {title: Widgets, version: '1.0'}
paths:
  /widgets:
    get:
      summary: List widgets
  /widgets/{id}:
    delete:
      summary: Delete widget
""",
        )
        extracted = OpenAPIRouteSource().extract_routes(tmp_path, store.conn, [unit])
        assert {(e["method"], e["route_or_trigger"]) for e in extracted} == {
            ("GET", "/widgets"),
            ("DELETE", "/widgets/{id}"),
        }
        assert all(e["confidence"] == "heuristic" for e in extracted)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Req Test (7): Incremental edit-equivalence on spec edit & handler edit/rename/delete
# ---------------------------------------------------------------------------


def test_incremental_edit_equivalence_spec_and_handler_edits(tmp_path: Path) -> None:
    """Req Test (7): incremental edit-equivalence on spec edit and handler edit/rename/delete."""
    repo = tmp_path / "edit-equiv"
    spec_path = repo / "src/main/resources/openapi.yml"
    ctrl_path = repo / "src/main/java/com/example/PetsController.java"
    _write(
        repo / "src/main/java/com/example/PetsApi.java",
        """package com.example;
public interface PetsApi {
    String listPets();
    String createPet();
}
""",
    )
    _write(
        ctrl_path,
        """package com.example;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class PetsController implements PetsApi {
    public String listPets() { return "pets"; }
    public String createPet() { return "created"; }
}
""",
    )
    _write(
        spec_path,
        """openapi: 3.0.3
info: {title: Pets, version: '1.0'}
paths:
  /pets:
    get:
      operationId: listPets
""",
    )

    inc_cache = tmp_path / "cache-inc"
    _index_and_read(repo, inc_cache, force_full=True)

    # (a) Spec edit: add POST /pets
    _write(
        spec_path,
        """openapi: 3.0.3
info: {title: Pets, version: '1.0'}
paths:
  /pets:
    get:
      operationId: listPets
    post:
      operationId: createPet
""",
    )
    inc_graph_a, inc_eps_a = _index_and_read(repo, inc_cache, force_full=False)
    cold_graph_a, cold_eps_a = _index_and_read(repo, tmp_path / "cache-cold-a", force_full=True)
    assert _normalize_graph(inc_graph_a) == _normalize_graph(cold_graph_a)
    assert inc_eps_a == cold_eps_a

    # (b) Handler edit + rename/delete: rename listPets -> listAllPets, delete createPet
    _write(
        ctrl_path,
        """package com.example;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class PetsController implements PetsApi {
    public String listAllPets() { return "all"; }
}
""",
    )
    inc_graph_b, inc_eps_b = _index_and_read(repo, inc_cache, force_full=False)
    cold_graph_b, cold_eps_b = _index_and_read(repo, tmp_path / "cache-cold-b", force_full=True)
    assert _normalize_graph(inc_graph_b) == _normalize_graph(cold_graph_b)
    assert inc_eps_b == cold_eps_b
    # With both operations now unlinked and no plugin routes, spec is gated off (0 openapi routes).
    assert [e for e in inc_eps_b if e.get("rule_id") == "route_source:openapi"] == []
