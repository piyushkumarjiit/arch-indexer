from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.checks.arch import _detect_dead_modules
from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.mcp import ReadOnlyMcpHandlers
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore

_SPRING_APP = (
    "package com.acme.app;\n"
    "import org.springframework.boot.SpringApplication;\n"
    "import org.springframework.boot.autoconfigure.SpringBootApplication;\n"
    "@SpringBootApplication\npublic class App {\n"
    "  public static void main(String[] args) { SpringApplication.run(App.class, args); }\n}\n"
)


def _index_and_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], files: dict[str, str]
) -> tuple[Path, Path, Path, dict]:
    repo = tmp_path / "repo"
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    docs_dir, cache_dir = tmp_path / "docs", tmp_path / "cache"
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
    return repo, docs_dir, cache_dir, json.loads(capsys.readouterr().out)


def _dead_modules(report: dict) -> list[str]:
    # `check-arch --format json` reports dead modules under "dead_modules" (and as
    # DEAD_MODULE entries in "errors"); fail loudly if that contract changes so the
    # negative assertions below can never pass vacuously.
    assert "dead_modules" in report, f"unexpected check-arch report keys: {sorted(report)}"
    return [str(d["path"]) for d in report["dead_modules"]]


def test_package_info_and_module_info_not_dead_modules(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "src/main/java/com/acme/app/App.java": _SPRING_APP,
        "src/main/java/com/acme/meta/package-info.java": "package com.acme.meta;\n",
        "src/main/java/com/acme/mod/module-info.java": (
            "module com.acme.mod { exports com.acme.app; }\n"
        ),
    }
    _, _, _, report = _index_and_check(tmp_path, capsys, files)
    dead = _dead_modules(report)
    assert not any("meta" in m or "mod" in m for m in dead), f"unexpected dead modules: {dead}"

    graph = {
        "modules": [{"id": "mod:app"}, {"id": "mod:meta"}, {"id": "mod:jmod"}],
        "files": [
            {"path": "src/main/java/com/acme/app/App.java", "module_id": "mod:app"},
            {"path": "src/main/java/com/acme/meta/package-info.java", "module_id": "mod:meta"},
            {"path": "src/main/java/com/acme/jmod/module-info.java", "module_id": "mod:jmod"},
        ],
    }
    nodes_by_id = {"ep:app": {"id": "ep:app", "kind": "entrypoint", "module_id": "mod:app"}}
    violations, _ = _detect_dead_modules(graph, nodes_by_id, [], {}, ())
    assert [v["target"] for v in violations] == []


def test_post_construct_and_pre_destroy_emit_event_and_clear_dead_module(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "src/main/java/com/acme/app/App.java": _SPRING_APP,
        "src/main/java/com/acme/lifecycle/StartupBean.java": (
            "package com.acme.lifecycle;\n"
            "import jakarta.annotation.PostConstruct;\n"
            "import jakarta.annotation.PreDestroy;\n"
            "import org.springframework.stereotype.Component;\n"
            "@Component\npublic class StartupBean {\n"
            "  @PostConstruct public void onStart() {}\n"
            "  @PreDestroy public void onStop() {}\n"
            "}\n"
        ),
    }
    repo, _, _, report = _index_and_check(tmp_path, capsys, files)
    unit = IndexUnit(
        unit_id="java:test",
        name="test",
        language="java",
        root_dir=repo,
        files=[repo / "src/main/java/com/acme/lifecycle/StartupBean.java"],
    )
    res = JavaPlugin().index_unit_tier2(unit)
    triggers = {(ep["kind"], ep["route_or_trigger"]) for ep in res.entrypoints}
    assert ("event", "@PostConstruct") in triggers
    assert ("event", "@PreDestroy") in triggers
    assert not any("lifecycle" in m for m in _dead_modules(report))


def test_registry_enhanced_for_dispatch_reaches_adapter_without_post_construct(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "src/main/java/com/acme/app/App.java": (
            "package com.acme.app;\n"
            "import com.acme.env.AdapterRegistry;\n"
            "import org.springframework.boot.SpringApplication;\n"
            "import org.springframework.boot.autoconfigure.SpringBootApplication;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "@SpringBootApplication\n@RestController\npublic class App {\n"
            "  private final AdapterRegistry registry;\n"
            "  public App(AdapterRegistry r) { this.registry = r; }\n"
            "  public static void main(String[] a) { SpringApplication.run(App.class, a); }\n"
            '  @GetMapping("/p") public String p() { return registry.describeAll(); }\n}\n'
        ),
        "src/main/java/com/acme/fw/RepoAdapter.java": (
            "package com.acme.fw;\npublic interface RepoAdapter { String descriptor(); }\n"
        ),
        "src/main/java/com/acme/env/AdapterRegistry.java": (
            "package com.acme.env;\nimport com.acme.fw.RepoAdapter;\nimport java.util.List;\n"
            "public class AdapterRegistry {\n"
            "  private final List<RepoAdapter> adapters;\n"
            "  public AdapterRegistry(List<RepoAdapter> found) { this.adapters = found; }\n"
            "  public String describeAll() {\n"
            '    String out = "";\n'
            "    for (RepoAdapter adapter : adapters) { out = adapter.descriptor(); }\n"
            "    return out;\n  }\n}\n"
        ),
        "src/main/java/com/acme/d2/D2Adapter.java": (
            "package com.acme.d2;\nimport com.acme.fw.RepoAdapter;\n"
            "import org.springframework.stereotype.Component;\n"
            "@Component\npublic class D2Adapter implements RepoAdapter {\n"
            '  @Override public String descriptor() { return "DOCUMENTUM_D2"; }\n}\n'
        ),
    }
    repo, docs_dir, cache_dir, report = _index_and_check(tmp_path, capsys, files)
    assert not any("d2" in m for m in _dead_modules(report)), f"d2 dead: {_dead_modules(report)}"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(paths.index_db) as store:
        reach = query_reach(store.conn, "D2Adapter.descriptor", repo=repo)
        assert reach.get("chains"), "expected reach chains to D2Adapter.descriptor"
    graph = json.loads((docs_dir / "graph.json").read_text(encoding="utf-8"))
    poly = [
        e
        for e in graph.get("edges", [])
        if (e.get("metadata") or {}).get("dispatch") == "polymorphic"
    ]
    assert any("D2Adapter.descriptor" in str(e.get("target")) for e in poly)


def test_cast_generic_local_var_dispatch_and_method_isolation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "src/main/java/com/acme/act/DomainActionHandler.java": (
            "package com.acme.act;\n"
            "public interface DomainActionHandler<I, O> { O execute(I in); }\n"
        ),
        "src/main/java/com/acme/act/OtherHelper.java": (
            "package com.acme.act;\n"
            "public class OtherHelper { public String execute(String s) { return s; } }\n"
        ),
        "src/main/java/com/acme/act/CompareActionHandler.java": (
            "package com.acme.act;\nimport org.springframework.stereotype.Component;\n"
            "@Component\npublic class CompareActionHandler "
            "implements DomainActionHandler<Object, Object> {\n"
            "  @Override public Object execute(Object input) { return input; }\n}\n"
        ),
        "src/main/java/com/acme/router/ActionRouter.java": (
            "package com.acme.router;\nimport com.acme.act.DomainActionHandler;\n"
            "import com.acme.act.OtherHelper;\nimport java.util.Optional;\n"
            "import org.springframework.web.bind.annotation.PostMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "@RestController\npublic class ActionRouter {\n"
            '  @PostMapping("/act")\n  public Object route(Optional<Object> opt, Object p) {\n'
            "    final DomainActionHandler<Object, Object> h = "
            "(DomainActionHandler<Object, Object>) opt.get();\n"
            "    return h.execute(p);\n  }\n"
            '  public String sibling(OtherHelper h) { return h.execute("ok"); }\n}\n'
        ),
    }
    repo, docs_dir, cache_dir, _ = _index_and_check(tmp_path, capsys, files)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    q = "SELECT callee_fqname FROM call_edges WHERE caller_fqname = ?"
    with IndexStore(paths.index_db) as store:
        reach = query_reach(store.conn, "CompareActionHandler.execute", repo=repo)
        assert reach.get("chains"), "expected reach chains to CompareActionHandler.execute"
        route_calls = [
            r[0] for r in store.conn.execute(q, ("com.acme.router.ActionRouter.route",)).fetchall()
        ]
        sibling_calls = [
            r[0]
            for r in store.conn.execute(q, ("com.acme.router.ActionRouter.sibling",)).fetchall()
        ]
    assert "com.acme.act.DomainActionHandler.execute" in route_calls
    assert "com.acme.act.OtherHelper.execute" not in route_calls
    assert "com.acme.act.OtherHelper.execute" in sibling_calls
    assert "com.acme.act.DomainActionHandler.execute" not in sibling_calls

    handlers = ReadOnlyMcpHandlers(repo, docs_dir=docs_dir, cache_dir=cache_dir)
    blast = handlers.dispatch("blast_radius", {"file_or_symbol": "DomainActionHandler.execute"})
    assert "ActionRouter.route" in json.dumps(blast)


def test_lexical_local_scope_blocks_and_field_shadowing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "src/main/java/com/acme/scope/PrimaryAdapter.java": (
            "package com.acme.scope;\n"
            'public class PrimaryAdapter { public String descriptor() { return "primary"; } }\n'
        ),
        "src/main/java/com/acme/scope/OtherAdapter.java": (
            "package com.acme.scope;\n"
            "public class OtherAdapter implements AutoCloseable {\n"
            '  public String descriptor() { return "other"; }\n'
            "  @Override public void close() {}\n"
            "}\n"
        ),
        "src/main/java/com/acme/scope/ScopeConsumer.java": (
            "package com.acme.scope;\n"
            "import java.util.List;\n"
            "public class ScopeConsumer {\n"
            "  private final PrimaryAdapter adapter = new PrimaryAdapter();\n"
            "  public void siblingLoops(List<PrimaryAdapter> first, List<OtherAdapter> second) {\n"
            "    for (PrimaryAdapter a : first) { a.descriptor(); }\n"
            "    for (OtherAdapter a : second) { a.descriptor(); }\n"
            "  }\n"
            "  public void siblingBranches(boolean flag) {\n"
            "    if (flag) {\n"
            "      PrimaryAdapter h = new PrimaryAdapter();\n"
            "      h.descriptor();\n"
            "    } else {\n"
            "      OtherAdapter h = new OtherAdapter();\n"
            "      h.descriptor();\n"
            "    }\n"
            "  }\n"
            "  public void fieldBeforeShadow(List<OtherAdapter> others) {\n"
            "    adapter.descriptor();\n"
            "    for (OtherAdapter adapter : others) {\n"
            "      adapter.descriptor();\n"
            "    }\n"
            "  }\n"
            "  public void tryWithResourcesCatchFinally() {\n"
            "    try (OtherAdapter adapter = new OtherAdapter()) {\n"
            "      adapter.close();\n"
            "    } catch (RuntimeException e) {\n"
            "      adapter.descriptor();\n"
            "    } finally {\n"
            "      adapter.descriptor();\n"
            "    }\n"
            "  }\n"
            "}\n"
        ),
    }
    repo, _, cache_dir, _ = _index_and_check(tmp_path, capsys, files)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    q = "SELECT callee_fqname FROM call_edges WHERE caller_fqname = ?"
    with IndexStore(paths.index_db) as store:
        loop_calls = [
            r[0]
            for r in store.conn.execute(
                q, ("com.acme.scope.ScopeConsumer.siblingLoops",)
            ).fetchall()
        ]
        branch_calls = [
            r[0]
            for r in store.conn.execute(
                q, ("com.acme.scope.ScopeConsumer.siblingBranches",)
            ).fetchall()
        ]
        field_calls = [
            r[0]
            for r in store.conn.execute(
                q, ("com.acme.scope.ScopeConsumer.fieldBeforeShadow",)
            ).fetchall()
        ]
        try_calls = [
            r[0]
            for r in store.conn.execute(
                q, ("com.acme.scope.ScopeConsumer.tryWithResourcesCatchFinally",)
            ).fetchall()
        ]
    assert "com.acme.scope.PrimaryAdapter.descriptor" in loop_calls
    assert "com.acme.scope.OtherAdapter.descriptor" in loop_calls
    assert "com.acme.scope.PrimaryAdapter.descriptor" in branch_calls
    assert "com.acme.scope.OtherAdapter.descriptor" in branch_calls
    assert "com.acme.scope.PrimaryAdapter.descriptor" in field_calls
    assert "com.acme.scope.OtherAdapter.descriptor" in field_calls
    assert "com.acme.scope.PrimaryAdapter.descriptor" in try_calls
    assert "com.acme.scope.OtherAdapter.descriptor" not in try_calls
