# SPDX-License-Identifier: FSL-1.1-ALv2
"""Generic validation of TOML boundary/entrypoint rules and inline examples (spec §6.1)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import load_graph
from arch_indexer.graph_rules import (
    classify_call_arg_rule,
    classify_image,
    classify_terraform,
    classify_token_rule,
    parse_call_arg_example,
)
from arch_indexer.rule_engine import (
    load_builtin_boundary_rules,
    load_builtin_entrypoint_rules,
)

FIXTURE_RULES_DIR = Path(__file__).parent / "fixtures" / "rules"


def test_builtin_boundary_rule_ids_are_unique_and_examples_pass() -> None:
    rules = load_builtin_boundary_rules()
    assert len(rules) >= 100
    seen_ids: set[str] = set()
    checked_examples = 0

    for rule in rules:
        assert rule.id.startswith("builtin:")
        assert rule.id not in seen_ids
        seen_ids.add(rule.id)

        eco = rule.ecosystems[0] if rule.ecosystems else None
        assert rule.examples.get("positive"), f"Rule {rule.id} missing positive examples"
        assert rule.examples.get("negative"), f"Rule {rule.id} missing negative examples"
        for pos in rule.examples.get("positive", ()):
            checked_examples += 1
            if rule.match_type == "terraform":
                hit = classify_terraform(pos, rules=rules)
                assert hit is not None and hit[1] == rule.canonical
            elif rule.match_type == "image":
                hit = classify_image(pos, rules=rules)
                assert hit is not None and hit[1] == rule.canonical
            elif rule.match_type == "call_arg":
                parsed = parse_call_arg_example(pos)
                assert parsed is not None, f"Rule {rule.id} invalid call_arg example {pos!r}"
                hit = classify_call_arg_rule(parsed[0], parsed[1], rules=rules, ecosystem=eco)
                assert hit is not None, f"Rule {rule.id} missed positive example {pos!r}"
                assert hit[2] == rule.canonical
            else:
                hit = classify_token_rule(pos, rules=rules, ecosystem=eco)
                assert hit is not None, f"Rule {rule.id} missed positive example {pos!r}"
                assert hit[2] == rule.canonical

        for neg in rule.examples.get("negative", ()):
            checked_examples += 1
            if rule.match_type == "terraform":
                hit = classify_terraform(neg, rules=rules)
                assert hit is None or hit[1] != rule.canonical
            elif rule.match_type == "image":
                hit = classify_image(neg, rules=rules)
                assert hit is None or hit[1] != rule.canonical
            elif rule.match_type == "call_arg":
                parsed = parse_call_arg_example(neg)
                assert parsed is not None, f"Rule {rule.id} invalid call_arg example {neg!r}"
                hit = classify_call_arg_rule(parsed[0], parsed[1], rules=rules, ecosystem=eco)
                assert hit is None or hit[4] != rule.id, (
                    f"Rule {rule.id} unexpectedly matched negative example {neg!r}"
                )
            else:
                hit = classify_token_rule(neg, rules=rules, ecosystem=eco)
                assert hit is None or hit[4] != rule.id, (
                    f"Rule {rule.id} unexpectedly matched negative example {neg!r}"
                )

    assert checked_examples > 0


def test_builtin_entrypoint_rule_fixtures_pass(tmp_path: Path) -> None:
    rules = {r.id: r for r in load_builtin_entrypoint_rules()}
    assert "builtin:route-literal-compare" in rules
    assert "builtin:action-executor" in rules

    # Check route-literal-compare positive & negative source fixtures
    rl_pos = FIXTURE_RULES_DIR / "route-literal-compare" / "positive.ts"
    rl_neg = FIXTURE_RULES_DIR / "route-literal-compare" / "negative.ts"
    repo1 = tmp_path / "r1"
    repo1.mkdir()
    (repo1 / "positive.ts").write_text(rl_pos.read_text(encoding="utf-8"), encoding="utf-8")
    (repo1 / "negative.ts").write_text(rl_neg.read_text(encoding="utf-8"), encoding="utf-8")
    c1 = tmp_path / "c1"
    assert main(["index", str(repo1), "--offline", "--force-full", "--cache-dir", str(c1)]) in (
        0,
        2,
    )
    g1 = load_graph(repo1 / "docs" / "graph.json")
    eps1 = [n for n in g1["nodes"] if n["kind"] == "entrypoint"]
    assert any(n["id"] == "ep:GET:/api/fixture" and n["file"] == "positive.ts" for n in eps1)
    assert not any(n["file"] == "negative.ts" for n in eps1)

    # Check action-executor inherits positive & negative source fixtures
    ae_pos = FIXTURE_RULES_DIR / "action-executor" / "PositiveJob.java"
    ae_neg = FIXTURE_RULES_DIR / "action-executor" / "NegativeHelper.java"
    repo2 = tmp_path / "r2"
    repo2.mkdir()
    (repo2 / "PositiveJob.java").write_text(ae_pos.read_text(encoding="utf-8"), encoding="utf-8")
    (repo2 / "NegativeHelper.java").write_text(ae_neg.read_text(encoding="utf-8"), encoding="utf-8")
    c2 = tmp_path / "c2"
    assert main(["index", str(repo2), "--offline", "--force-full", "--cache-dir", str(c2)]) in (
        0,
        2,
    )
    g2 = load_graph(repo2 / "docs" / "graph.json")
    eps2 = {n["id"]: n for n in g2["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:job:com.acme.PositiveJob.execute" in eps2
    assert "ep:job:com.acme.NegativeHelper.execute" not in eps2


def test_incremental_index_purges_stale_rule_entrypoints_and_skips_duplicate_eval(
    tmp_path: Path, monkeypatch
) -> None:
    import arch_indexer.graph as graph_mod
    from arch_indexer.config import RepoCachePaths
    from arch_indexer.store import IndexStore

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "BaseJob.java").write_text(
        "package com.acme;\npublic interface BaseJob { void run(); }\n",
        encoding="utf-8",
    )
    (repo / "WorkerJob.java").write_text(
        "package com.acme;\n"
        "public class WorkerJob implements BaseJob {\n"
        "    public void run() {}\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / ".arch-indexer.toml").write_text(
        "[[rule]]\n"
        'id = "repo:custom-worker"\n'
        'kind = "entrypoint"\n'
        'entry_kind = "job"\n'
        "[rule.match]\n"
        'inherits = "BaseJob"\n'
        'method = "run"\n',
        encoding="utf-8",
    )
    cache = tmp_path / "cache"

    eval_calls = 0
    orig_eval = graph_mod.evaluate_entrypoint_rules

    def counted_graph_eval(*args, **kwargs):
        nonlocal eval_calls
        eval_calls += 1
        return orig_eval(*args, **kwargs)

    monkeypatch.setattr(graph_mod, "evaluate_entrypoint_rules", counted_graph_eval)

    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    assert eval_calls == 0  # indexer.py already evaluated rules; build_graph must not duplicate it.

    g1 = load_graph(repo / "docs" / "graph.json")
    eps1 = {n["id"] for n in g1["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:job:com.acme.WorkerJob.run" in eps1

    # Remove the custom rule from .arch-indexer.toml and run incremental index (no --force-full).
    (repo / ".arch-indexer.toml").write_text("", encoding="utf-8")
    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    assert eval_calls == 0

    g2 = load_graph(repo / "docs" / "graph.json")
    eps2 = {n["id"] for n in g2["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:job:com.acme.WorkerJob.run" not in eps2

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        stale_eps = [
            r for r in store.get_entrypoint_records() if r.get("rule_id") == "repo:custom-worker"
        ]
        assert stale_eps == []


def test_entrypoint_gates_exclude_legacy_test_paths(tmp_path: Path) -> None:
    from arch_indexer.config import RepoCachePaths
    from arch_indexer.store import IndexStore

    repo = tmp_path / "repo"
    express_source = (
        "const express = require('express');\n"
        "const app = express();\n"
        "function listItems(req, res) { res.json([]); }\n"
        "app.get('{route}', listItems);\n"
        "app.listen(3000);\n"
    )
    node_server_source = (
        "const {{ createServer }} = require('node:http');\n\n"
        "function handle(req, res, path, method) {{\n"
        "  if (path === '{route}' && method === 'GET') {{\n"
        "    res.end('ok');\n"
        "  }}\n"
        "}}\n\n"
        "function startServer() {{\n"
        "  return createServer((req, res) => handle(req, res, req.url, req.method));\n"
        "}}\n"
    )
    fastapi_source = (
        "from fastapi import FastAPI\n\n"
        "app = FastAPI()\n\n\n"
        "@app.get('{route}')\n"
        "def handler():\n"
        "    return {{}}\n"
    )
    gin_source = (
        "package server\n\n"
        'import "github.com/gin-gonic/gin"\n\n'
        "func {func_name}(r *gin.Engine) {\n"
        '    r.GET("{route}", func(c *gin.Context) {})\n'
        "}\n"
    )
    java_source = (
        "package com.acme;\n\n"
        "import org.springframework.web.bind.annotation.GetMapping;\n"
        "import org.springframework.web.bind.annotation.RestController;\n\n"
        "@RestController\n"
        "public class {class_name} {\n"
        '    @GetMapping("{route}")\n'
        "    public String list() {\n"
        '        return "ok";\n'
        "    }\n"
        "}\n"
    )
    java_main_source = (
        "package com.acme;\n\n"
        "import org.springframework.boot.SpringApplication;\n"
        "import org.springframework.boot.autoconfigure.SpringBootApplication;\n\n"
        "@SpringBootApplication\n"
        "public class {class_name} {\n"
        "    public static void main(String[] args) {\n"
        "        SpringApplication.run({class_name}.class, args);\n"
        "    }\n"
        "}\n"
    )
    fetch_source = "export function load() {\n  return fetch('{route}');\n}\n"
    sources = {
        "server/app.js": express_source.replace("{route}", "/api/items"),
        "spec/helpers/server.js": express_source.replace("{route}", "/api/spec-helper"),
        "test_api.js": express_source.replace("{route}", "/api/test-api"),
        "src/routes_test.ts": express_source.replace("{route}", "/api/routes-test"),
        "server/router.js": node_server_source.format(route="/api/product-router"),
        "spec/router.js": node_server_source.format(route="/api/spec-router"),
        "server/api.py": fastapi_source.format(route="/api/python-product"),
        "spec/api.py": fastapi_source.format(route="/api/spec-python"),
        "server/client.ts": fetch_source.replace("{route}", "/api/product-client"),
        "spec/api.test.ts": fetch_source.replace("{route}", "/api/test-client"),
        "server/router.go": gin_source.replace("{func_name}", "registerProduct").replace(
            "{route}", "/api/product-go"
        ),
        "server/router_test.go": gin_source.replace("{func_name}", "registerTest").replace(
            "{route}", "/api/test-go"
        ),
        "internal/spec/server.go": gin_source.replace("{func_name}", "registerSpecProduct").replace(
            "{route}", "/api/spec-go"
        ),
        "cmd/main.go": "package main\n\nfunc main() {}\n",
        "cmd/main_test.go": "package main\n\nfunc main() {}\n",
        "src/main/java/com/acme/ProductController.java": java_source.replace(
            "{class_name}", "ProductController"
        ).replace("{route}", "/api/product-java"),
        "src/main/java/com/acme/api/spec/OrderController.java": java_source.replace(
            "{class_name}", "OrderController"
        ).replace("{route}", "/api/spec-java"),
        "src/main/java/com/acme/Latest.java": java_source.replace("{class_name}", "Latest").replace(
            "{route}", "/api/latest"
        ),
        "src/main/java/com/acme/Contest.java": java_main_source.replace("{class_name}", "Contest"),
        "src/test/java/com/acme/TestController.java": java_source.replace(
            "{class_name}", "TestController"
        ).replace("{route}", "/api/test-java"),
        "src/test/java/com/acme/FooTest.java": java_source.replace(
            "{class_name}", "FooTest"
        ).replace("{route}", "/api/foo-test"),
        "app/spec/api.py": fastapi_source.format(route="/api/app-spec-python"),
    }
    for rel_path, content in sources.items():
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        file_paths = {row.get("file_path") for row in store.get_entrypoint_records()}

    assert {
        "server/app.js",
        "server/router.js",
        "server/api.py",
        "server/client.ts",
        "server/router.go",
        "cmd/main.go",
        "src/main/java/com/acme/ProductController.java",
        "src/main/java/com/acme/api/spec/OrderController.java",
        "src/main/java/com/acme/Latest.java",
        "src/main/java/com/acme/Contest.java",
        "internal/spec/server.go",
        "spec/api.py",
        "app/spec/api.py",
    } <= file_paths
    assert not file_paths & {
        "spec/helpers/server.js",
        "spec/router.js",
        "test_api.js",
        "src/routes_test.ts",
        "server/router_test.go",
        "cmd/main_test.go",
        "src/test/java/com/acme/TestController.java",
        "src/test/java/com/acme/FooTest.java",
    }

    included_cache = tmp_path / "cache_included"
    assert main(
        [
            "index",
            str(repo),
            "--offline",
            "--include-tests",
            "--cache-dir",
            str(included_cache),
        ]
    ) in (0, 2)
    included_cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=included_cache)
    with IndexStore(included_cache_paths.index_db, read_only=True) as store:
        included_file_paths = {row.get("file_path") for row in store.get_entrypoint_records()}
    assert {
        "spec/helpers/server.js",
        "spec/router.js",
        "spec/api.test.ts",
        "server/router_test.go",
        "src/test/java/com/acme/TestController.java",
        "src/test/java/com/acme/FooTest.java",
    } <= included_file_paths


def test_route_literal_rule_excludes_mjs_test_files(tmp_path: Path) -> None:
    """T2.4: .test.mjs files must never leak into SQLite entrypoints."""
    from arch_indexer.config import RepoCachePaths
    from arch_indexer.store import IndexStore

    repo = tmp_path / "repo"
    (repo / "server").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "server" / "app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "function listItems(req, res) { res.json([]); }\n"
        "app.get('/api/items', listItems);\n"
        "app.listen(3000);\n",
        encoding="utf-8",
    )
    (repo / "web" / "app.test.mjs").write_text(
        "const app = { get: () => {}, listen: () => {} };\n"
        "app.get('/api/leaked-mjs-test', () => {});\n"
        "app.listen(3001);\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        rows = store.get_entrypoint_records()
    assert not any("app.test.mjs" in str(row.get("file_path", "")) for row in rows), rows
    assert any(row.get("file_path") == "server/app.js" for row in rows), rows
