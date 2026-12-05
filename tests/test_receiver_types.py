"""Tests for explicit intra-file receiver-type propagation (core/receiver_types.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Parser

from arch_indexer.core.receiver_types import resolve_receiver_boundary_candidates
from arch_indexer.core.store import IndexStore
from arch_indexer.facts import extract_facts
from arch_indexer.graph import build_graph
from arch_indexer.graph_rules import edge_kind_for_token
from arch_indexer.rule_engine import BoundaryRule

_PY_LANG = Language(tspython.language())
_TS_LANG = Language(tstypescript.language_typescript())


def _extract(tmp_path: Path, rel: str, src: str, fqname: str, start: int, end: int):
    full = tmp_path / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    data = src.encode("utf-8")
    full.write_bytes(data)
    lang = "typescript" if rel.endswith(".ts") else "python"
    tree = Parser(_TS_LANG if lang == "typescript" else _PY_LANG).parse(data)
    facts = extract_facts(lang, rel, data, tree, "app")
    sym = {
        "fqname": fqname,
        "file_path": rel,
        "kind": "function",
        "start_line": start,
        "end_line": end,
    }
    return facts, {rel: [sym]}


def test_python_comprehension_targets_do_not_shadow_after_the_comprehension(
    tmp_path: Path,
) -> None:
    src = (
        "import redis\n\n"
        "def read(rows):\n"
        "    r = redis.Redis()\n"
        "    [r.get(x) for r in rows]\n"
        "    (r.get(x) for r in rows)\n"
        "    r.get('k')\n"
    )
    facts, syms = _extract(tmp_path, "svc/comp.py", src, "app.comp.read", 3, 7)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/comp.py": "pypi"}, boundaries={}
    )
    assert [(c["line"], c["token"]) for c in cands] == [(7, "redis.Redis.get")]


def test_typescript_block_scoped_bindings_do_not_leak_past_their_block(tmp_path: Path) -> None:
    src = (
        'import { createClient } from "redis";\n\n'
        "const c = createClient();\n\n"
        "function work(xs) {\n"
        "  for (const c of xs) {\n"
        "    c.get('a');\n"
        "  }\n"
        "  if (xs) {\n"
        "    const c = parse(xs);\n"
        "  }\n"
        "  try {\n"
        "  } catch (c) {\n"
        "    c.get('b');\n"
        "  }\n"
        "  c.get('k');\n"
        "}\n"
    )
    facts, syms = _extract(tmp_path, "svc/blocks.ts", src, "app.blocks.work", 5, 17)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/blocks.ts": "npm"}, boundaries={}
    )
    assert [(c["line"], c["token"]) for c in cands] == [(16, "redis.createClient.get")]


def test_typescript_callback_generator_and_destructured_params_shadow_outer_binding(
    tmp_path: Path,
) -> None:
    src = (
        'import { createClient } from "redis";\n\n'
        "const c = createClient();\n\n"
        "const fn = function (c) {\n"
        "  c.get('a');\n"
        "};\n"
        "const gen = function* (c) {\n"
        "  c.get('b');\n"
        "};\n"
        "function* decl(c) {\n"
        "  c.get('c');\n"
        "}\n"
        "function destructured({ c = seed }) {\n"
        "  c.get('d');\n"
        "}\n"
    )
    facts, syms = _extract(tmp_path, "svc/cb.ts", src, "app.cb", 1, 16)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/cb.ts": "npm"}, boundaries={}
    )
    assert cands == []


def test_python_parameter_annotation_emits_sqlalchemy_candidate(tmp_path: Path) -> None:
    src = (
        "from sqlalchemy.orm import Session\n\n"
        "def save_item(session: Session, obj) -> None:\n    session.add(obj)\n"
    )
    facts, syms = _extract(tmp_path, "svc/repo.py", src, "app.repo.save_item", 3, 4)
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts,
        [],
        [],
        syms,
        repo=tmp_path,
        eco_by_file={"svc/repo.py": "pypi"},
        boundaries=boundaries,
    )
    assert len(cands) == 1
    assert cands[0]["target"] == "ds:sqlalchemy"
    assert cands[0]["token"] == "sqlalchemy.orm.Session.add"
    assert cands[0]["source_fqname"] == "app.repo.save_item"
    assert "svc/repo.py:4" in boundaries["ds:sqlalchemy"]["evidence"]


def test_python_factory_assignment_emits_redis_read_and_write(tmp_path: Path) -> None:
    src = (
        "import redis\n\ndef cache_ops(url: str, k: str, v: str) -> None:\n"
        "    r = redis.from_url(url)\n    r.get(k)\n    r.setex(k, 60, v)\n"
    )
    facts, syms = _extract(tmp_path, "svc/cache.py", src, "app.cache.cache_ops", 3, 6)
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts,
        [],
        [],
        syms,
        repo=tmp_path,
        eco_by_file={"svc/cache.py": "pypi"},
        boundaries=boundaries,
    )
    assert [c["target"] for c in cands] == ["ds:redis", "ds:redis"]
    assert [c["token"] for c in cands] == ["redis.from_url.get", "redis.from_url.setex"]
    assert (
        edge_kind_for_token(cands[0]["token"], boundary_kind=cands[0]["boundary_kind"]) == "reads"
    )


def test_python_with_context_manager_emits_only_for_bound_method_calls(tmp_path: Path) -> None:
    src = (
        "from sqlalchemy.orm import Session\n\ndef run_query(engine, stmt) -> None:\n"
        "    Session(engine)\n    with Session(engine) as s:\n"
        "        s.execute(stmt)\n        s.commit()\n"
    )
    facts, syms = _extract(tmp_path, "svc/db.py", src, "app.db.run_query", 3, 7)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/db.py": "pypi"}, boundaries={}
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (6, "ds:sqlalchemy", "sqlalchemy.orm.Session.execute"),
        (7, "ds:sqlalchemy", "sqlalchemy.orm.Session.commit"),
    ]


def test_negative_control_untyped_receiver_emits_zero_edges(tmp_path: Path) -> None:
    src = "def foo(redis_client, session):\n    redis_client.get('k')\n    session.add('x')\n"
    facts, syms = _extract(tmp_path, "svc/untyped.py", src, "app.untyped.foo", 1, 3)
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts,
        [],
        [],
        syms,
        repo=tmp_path,
        eco_by_file={"svc/untyped.py": "pypi"},
        boundaries=boundaries,
    )
    assert cands == [] and boundaries == {}


def test_respects_request_calls_exclude_and_deduplicates(tmp_path: Path) -> None:
    src = (
        "import httpx\n\nasync def fetch(url: str) -> None:\n"
        "    async with httpx.AsyncClient() as client:\n        client.headers\n"
        "        await client.aclose()\n        await client.get(url)\n"
    )
    facts, syms = _extract(tmp_path, "svc/http.py", src, "app.http.fetch", 3, 7)
    rule = BoundaryRule(
        id="test:httpx",
        kind="external",
        boundary_kind="http_api",
        canonical="http",
        label="HTTP API",
        match_type="sink_token",
        pattern="httpx",
        request_calls=("*.get", "*.post"),
        exclude=("httpx.internal",),
    )
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, rules=[rule], boundaries=boundaries
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (7, "ext:http", "httpx.AsyncClient.get")
    ]
    assert (
        resolve_receiver_boundary_candidates(
            facts, [], [], syms, repo=tmp_path, rules=[rule], boundaries=boundaries
        )
        == []
    )


def test_typescript_typed_param_and_new_expression(tmp_path: Path) -> None:
    src = (
        'import { createClient, RedisClientType } from "redis";\n\n'
        "function work(c1: RedisClientType) {\n    c1.get('a');\n"
        "    const c2 = createClient();\n    c2.set('b', '1');\n}\n"
    )
    facts, syms = _extract(tmp_path, "svc/cache.ts", src, "app.cache.work", 3, 7)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/cache.ts": "npm"}, boundaries={}
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (4, "ds:redis", "redis.RedisClientType.get"),
        (6, "ds:redis", "redis.createClient.set"),
    ]


def test_untyped_rebinding_and_parameter_hide_outer_typed_binding(tmp_path: Path) -> None:
    src = (
        "import httpx\nimport redis\n\nclient = httpx.Client()\n\n"
        "def with_param(client, url):\n    client.get(url)\n\n"
        "def rebound(value):\n"
        "    r = redis.from_url('redis://localhost')\n"
        "    r = parse(value)\n"
        "    r.get('k')\n"
        "    for r in value:\n"
        "        r.set('k', 'v')\n"
    )
    facts, syms = _extract(tmp_path, "svc/stale.py", src, "app.stale", 1, 14)
    syms["svc/stale.py"] = [
        {
            "fqname": name,
            "file_path": "svc/stale.py",
            "kind": "function",
            "start_line": start,
            "end_line": end,
        }
        for name, start, end in (
            ("app.stale.with_param", 6, 7),
            ("app.stale.rebound", 9, 14),
        )
    ]
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts,
        [],
        [],
        syms,
        repo=tmp_path,
        eco_by_file={"svc/stale.py": "pypi"},
        boundaries=boundaries,
    )
    assert cands == [] and boundaries == {}


def test_typescript_untyped_param_and_reassignment_hide_outer_typed_binding(
    tmp_path: Path,
) -> None:
    src = (
        'import { createClient } from "redis";\n\n'
        "const c = createClient();\n\n"
        "function withParam(c) {\n    c.get('a');\n}\n\n"
        "function rebound(value) {\n"
        "    let r = createClient();\n"
        "    r = parse(value);\n"
        "    r.set('k', 'v');\n"
        "    for (const r of value) {\n        r.get('b');\n    }\n"
        "}\n"
    )
    facts, syms = _extract(tmp_path, "svc/stale.ts", src, "app.stale", 1, 14)
    syms["svc/stale.ts"] = [
        {
            "fqname": name,
            "file_path": "svc/stale.ts",
            "kind": "function",
            "start_line": start,
            "end_line": end,
        }
        for name, start, end in (
            ("app.stale.withParam", 5, 7),
            ("app.stale.rebound", 9, 14),
        )
    ]
    cands = resolve_receiver_boundary_candidates(
        facts,
        [],
        [],
        syms,
        repo=tmp_path,
        eco_by_file={"svc/stale.ts": "npm"},
        boundaries={},
    )
    assert cands == []


def test_build_graph_suppresses_resolved_relative_http_calls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    src = (
        "import httpx\n\ndef fetch_users():\n"
        "    client = httpx.Client()\n"
        "    client.get('/users')\n"
    )
    facts, _ = _extract(repo, "app/http.py", src, "app.http.fetch_users", 3, 5)
    other_facts, _ = _extract(repo, "app/other.py", src, "app.other.fetch_users", 3, 5)
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_files(
            [
                {
                    "path": path,
                    "language": "python",
                    "sha256": "0" * 64,
                    "line_count": 5,
                    "module": path.removesuffix(".py").replace("/", "."),
                    "tier": "tree-sitter",
                }
                for path in ("app/http.py", "app/other.py")
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": fqname,
                    "name": "fetch_users",
                    "kind": "function",
                    "file_path": path,
                    "start_line": 3,
                    "end_line": 5,
                    "body_sha256": "1" * 64,
                }
                for path, fqname in (
                    ("app/http.py", "app.http.fetch_users"),
                    ("app/other.py", "app.other.fetch_users"),
                )
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "get",
                    "method": "GET",
                    "route_or_trigger": "/users",
                    "file_path": "app/http.py",
                    "line": 5,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                }
            ]
        )
        store.insert_facts([*facts, *other_facts])
        graph = build_graph(store, repo)
    http_edges = [(e["file"], e["line"]) for e in graph["edges"] if e["target"] == "ext:http"]
    assert http_edges == [("app/other.py", 5)]
    sink_evidence = {
        site
        for record in graph.get("external_sinks", [])
        if record["id"] == "ext:http"
        for site in record["evidence"]
    }
    assert sink_evidence == {"app/other.py:5"}


def test_build_graph_integrates_receiver_type_candidates(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    src = (
        "import redis\n\ndef read_key(k: str) -> None:\n"
        "    r = redis.from_url('redis://localhost:6379/0')\n    r.get(k)\n"
    )
    facts, _ = _extract(repo, "app/cache.py", src, "app.cache.read_key", 3, 5)
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_files(
            [
                {
                    "path": "app/cache.py",
                    "language": "python",
                    "sha256": "0" * 64,
                    "line_count": 5,
                    "module": "app.cache",
                    "tier": "tree-sitter",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.cache.read_key",
                    "name": "read_key",
                    "kind": "function",
                    "file_path": "app/cache.py",
                    "start_line": 3,
                    "end_line": 5,
                    "body_sha256": "1" * 64,
                }
            ]
        )
        store.insert_facts(facts)
        graph = build_graph(store, repo)
    assert ("ds:redis", "reads") in {(e["target"], e["kind"]) for e in graph["edges"]}
    assert any(ds["id"] == "ds:redis" for ds in graph["data_stores"])


def test_call_return_values_do_not_become_typed_receivers(tmp_path: Path) -> None:
    py_src = (
        "import redis\n"
        "import requests\n"
        "from sqlalchemy import select\n\n"
        "def work(k, extra, u, User, x):\n"
        "    r = redis.Redis()\n"
        "    data = r.hgetall(k)\n"
        "    data.update(extra)\n"
        "    resp = requests.get(u)\n"
        "    body = resp.json()\n"
        "    body.get('id')\n"
        "    stmt = select(User)\n"
        "    stmt.where(x)\n"
        "    r2 = redis.from_url(u)\n"
        "    r2.get(k)\n"
    )
    py_facts, py_syms = _extract(tmp_path, "svc/ret.py", py_src, "app.ret.work", 5, 15)
    py_cands = resolve_receiver_boundary_candidates(
        py_facts,
        [],
        [],
        py_syms,
        repo=tmp_path,
        eco_by_file={"svc/ret.py": "pypi"},
        boundaries={},
    )
    assert [(c["line"], c["target"], c["token"]) for c in py_cands] == [
        (7, "ds:redis", "redis.Redis.hgetall"),
        (15, "ds:redis", "redis.from_url.get"),
    ]

    ts_src = (
        'import axios from "axios";\n'
        'import { createClient } from "redis";\n\n'
        "async function run() {\n"
        '  const resp = await axios.get("/x");\n'
        "  resp.toString();\n"
        "  const api = axios.create();\n"
        '  api.post("https://example.com");\n'
        "  const c = createClient();\n"
        '  c.get("k");\n'
        "}\n"
    )
    ts_facts, ts_syms = _extract(tmp_path, "svc/ret.ts", ts_src, "app.ret.run", 4, 11)
    ts_cands = resolve_receiver_boundary_candidates(
        ts_facts,
        [],
        [],
        ts_syms,
        repo=tmp_path,
        eco_by_file={"svc/ret.ts": "npm"},
        boundaries={},
    )
    assert [(c["line"], c["target"], c["token"]) for c in ts_cands] == [
        (8, "ext:http", "axios.create.post"),
        (10, "ds:redis", "redis.createClient.get"),
    ]


def test_block_reassignments_and_walrus_bind_to_declaring_scope(tmp_path: Path) -> None:
    ts_src = (
        'import { createClient } from "redis";\n\n'
        "let client;\n"
        "function initAndRead() {\n"
        "  if (!client) { client = createClient(); }\n"
        '  client.get("k");\n'
        "  let c;\n"
        "  try { c = createClient(); } catch (e) {}\n"
        '  c.get("k2");\n'
        "}\n\n"
        "const outer = createClient();\n"
        "function shadow() {\n"
        "  { let outer; outer = other(); }\n"
        '  outer.get("k3");\n'
        "}\n"
    )
    ts_facts, ts_syms = _extract(tmp_path, "svc/reassign.ts", ts_src, "app.reassign", 1, 16)
    ts_syms["svc/reassign.ts"] = [
        {
            "fqname": "app.reassign.initAndRead",
            "file_path": "svc/reassign.ts",
            "kind": "function",
            "start_line": 4,
            "end_line": 10,
        },
        {
            "fqname": "app.reassign.shadow",
            "file_path": "svc/reassign.ts",
            "kind": "function",
            "start_line": 13,
            "end_line": 16,
        },
    ]
    ts_cands = resolve_receiver_boundary_candidates(
        ts_facts,
        [],
        [],
        ts_syms,
        repo=tmp_path,
        eco_by_file={"svc/reassign.ts": "npm"},
        boundaries={},
    )
    assert [(c["line"], c["target"], c["token"]) for c in ts_cands] == [
        (6, "ds:redis", "redis.createClient.get"),
        (9, "ds:redis", "redis.createClient.get"),
        (15, "ds:redis", "redis.createClient.get"),
    ]

    py_src = (
        "import redis\n\n"
        "def walrus_case(rows):\n"
        "    [(r := redis.Redis()) for x in rows]\n"
        '    r.get("k")\n'
    )
    py_facts, py_syms = _extract(tmp_path, "svc/walrus.py", py_src, "app.walrus.walrus_case", 3, 5)
    py_cands = resolve_receiver_boundary_candidates(
        py_facts,
        [],
        [],
        py_syms,
        repo=tmp_path,
        eco_by_file={"svc/walrus.py": "pypi"},
        boundaries={},
    )
    assert [(c["line"], c["target"], c["token"]) for c in py_cands] == [
        (5, "ds:redis", "redis.Redis.get")
    ]


def test_python_class_body_bindings_are_invisible_to_methods_and_module_functions(
    tmp_path: Path,
) -> None:
    src = (
        "import redis\n"
        "from app.state import cache\n"
        "store = redis.Redis()\n\n"
        "class Settings:\n"
        "    cache: redis.Redis\n"
        "    store = None\n\n"
        "    def method(self, k):\n"
        "        cache.get(k)\n"
        "        store.get(k)\n\n"
        "def handler(k):\n"
        "    cache.get(k)\n"
    )
    facts, syms = _extract(tmp_path, "svc/cls.py", src, "app.cls.Settings.method", 5, 14)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/cls.py": "pypi"}, boundaries={}
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (11, "ds:redis", "redis.Redis.get")
    ]


def test_unreadable_source_file_is_skipped_without_raising(
    tmp_path: Path, monkeypatch: Any
) -> None:
    src = "import redis\n\ndef read():\n    r = redis.Redis()\n    r.get('k')\n"
    facts, syms = _extract(tmp_path, "svc/locked.py", src, "app.locked.read", 3, 5)
    real_read_bytes = Path.read_bytes

    def fake_read_bytes(self: Path) -> bytes:
        if self.name == "locked.py":
            raise PermissionError("denied")
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", fake_read_bytes)
    cands = resolve_receiver_boundary_candidates(
        facts, [], [], syms, repo=tmp_path, eco_by_file={"svc/locked.py": "pypi"}, boundaries={}
    )
    assert cands == []
