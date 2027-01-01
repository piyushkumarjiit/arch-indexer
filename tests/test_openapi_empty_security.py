"""Tests for OpenAPI empty security requirements (`[{}]` and `[{scheme}, {}]`)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PUBLIC,
    combine_auth_status_pairs,
)
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.spec_openapi import OpenAPIRouteSource
from arch_indexer.core.store import IndexStore


def _extract_openapi(tmp_path: Path, spec_yaml: str) -> dict[tuple[str, str], dict]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def op():\n    return 'ok'\n", encoding="utf-8")
    (repo / "openapi.yaml").write_text(spec_yaml, encoding="utf-8")

    cache_dir = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    paths.index_db.parent.mkdir(parents=True, exist_ok=True)
    store = IndexStore(paths.index_db)
    try:
        store.insert_files(
            [
                {
                    "path": "app.py",
                    "language": "python",
                    "module": "app",
                    "line_count": 2,
                    "tier": "tier2",
                    "sha256": "x",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.op",
                    "name": "op",
                    "kind": "function",
                    "file_path": "app.py",
                    "start_line": 1,
                    "end_line": 2,
                    "body_sha256": "s0",
                }
            ]
        )
        units = [IndexUnit(unit_id="py:root", name="py:root", language="python", root_dir=repo)]
        routes = OpenAPIRouteSource().extract_routes(repo, store.conn, units)
    finally:
        store.close()
    return {(r["method"], r["route_or_trigger"]): r for r in routes}


def test_openapi_optional_and_empty_object_security_shapes(tmp_path: Path) -> None:
    spec_yaml = """\
openapi: 3.0.3
info:
  title: Test
  version: "1.0"
components:
  securitySchemes:
    ApiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
paths:
  /optional:
    get:
      operationId: app.op
      security:
        - ApiKeyAuth: []
        - {}
      responses:
        "200":
          description: ok
  /public-empty-obj:
    get:
      security:
        - {}
      responses:
        "200":
          description: ok
  /public-empty-list:
    get:
      security: []
      responses:
        "200":
          description: ok
  /unknown:
    get:
      responses:
        "200":
          description: ok
"""
    by_op = _extract_openapi(tmp_path, spec_yaml)

    opt = by_op[("GET", "/optional")]
    assert opt["auth_status"] == AUTH_STATUS_OPTIONAL
    assert opt["auth_status_reason"] is None
    assert json.loads(opt["auth_symbols_json"]) == []

    pub_obj = by_op[("GET", "/public-empty-obj")]
    assert pub_obj["auth_status"] == AUTH_STATUS_PUBLIC
    assert pub_obj["auth_status_reason"] is None
    assert json.loads(pub_obj["auth_symbols_json"]) == []

    pub_list = by_op[("GET", "/public-empty-list")]
    assert pub_list["auth_status"] == AUTH_STATUS_PUBLIC
    assert pub_list["auth_status_reason"] is None

    unk = by_op[("GET", "/unknown")]
    assert unk["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert unk["auth_status_reason"] == AUTH_REASON_NO_GUARD_DECORATOR


def test_merged_not_determined_code_row_beats_openapi_optional_and_public() -> None:
    assert combine_auth_status_pairs(
        [
            (AUTH_STATUS_NOT_DETERMINED, "drf_permission_open"),
            (AUTH_STATUS_OPTIONAL, None),
        ]
    ) == (AUTH_STATUS_NOT_DETERMINED, "drf_permission_open")
    assert combine_auth_status_pairs(
        [
            (AUTH_STATUS_PUBLIC, None),
            (AUTH_STATUS_NOT_DETERMINED, "unresolved_guard"),
        ]
    ) == (AUTH_STATUS_NOT_DETERMINED, "unresolved_guard")
