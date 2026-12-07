"""Regression tests for accuracy round 2 PR A:
1. Cross-unit SpringApplication.run boots edges for @PostConstruct/@PreDestroy.
2. CLI-run FastAPI/Starlette lifespan sidecar is not an ORPHAN_ENTRYPOINT.
3. Default exclusion of e2e, e2e-*, e2e_* path segments without excluding demo.
"""

from __future__ import annotations

from pathlib import Path

from arch_indexer.checks.arch import check_arch
from arch_indexer.cli import main
from arch_indexer.core.source_scope import in_scope, is_excluded_by_scope, is_test_path
from arch_indexer.graph import load_graph

BOOT_WITH_SCAN = """package com.example.boot;

import jakarta.annotation.PostConstruct;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication(scanBasePackages = "com.example")
public class AppMain {
    @PostConstruct
    public void bootInit() {}

    public static void main(String[] args) {
        SpringApplication.run(AppMain.class, args);
    }
}
"""

SIBLING_LIFECYCLE = """package com.example.worker;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;

public class WorkerLifecycle {
    @PostConstruct
    public void startWorker() {}

    @PreDestroy
    public void stopWorker() {}
}
"""

UNRELATED_LIFECYCLE = """package org.unrelated.svc;

import jakarta.annotation.PostConstruct;

public class UnrelatedLifecycle {
    @PostConstruct
    public void initOther() {}
}
"""

BOOT_DEFAULT_PKG = """package demo.app;

import jakarta.annotation.PostConstruct;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class DefaultApp {
    @PostConstruct
    public void localInit() {}

    public static void main(String[] args) {
        SpringApplication.run(DefaultApp.class, args);
    }
}
"""

SIBLING_SUBPKG = """package demo.app.jobs;

import jakarta.annotation.PreDestroy;

public class SiblingJob {
    @PreDestroy
    public void cleanupJob() {}
}
"""

SIBLING_PREFIX_COLLISION = """package demo.apple;

import jakarta.annotation.PostConstruct;

public class AppleBean {
    @PostConstruct
    public void appleInit() {}
}
"""


def _write_java(repo: Path, module: str, rel: str, text: str) -> None:
    target = repo / module / "src/main/java" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    pom = repo / module / "pom.xml"
    if not pom.exists():
        pom.write_text(f"<project><artifactId>{module}</artifactId></project>", encoding="utf-8")


def test_cross_unit_spring_boot_reaches_sibling_lifecycle_without_unrelated_app(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _write_java(repo, "acp-boot", "com/example/boot/AppMain.java", BOOT_WITH_SCAN)
    _write_java(repo, "acp-worker", "com/example/worker/WorkerLifecycle.java", SIBLING_LIFECYCLE)
    _write_java(repo, "other-app", "org/unrelated/svc/UnrelatedLifecycle.java", UNRELATED_LIFECYCLE)

    cache = tmp_path / "cache"
    main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    graph = load_graph(repo / "docs" / "graph.json")
    by_symbol = {n["id"]: n["symbol"] for n in graph["nodes"]}
    main_node = next(
        n
        for n in graph["nodes"]
        if n["metadata"].get("kind") == "process" and n["symbol"] == "main"
    )
    booted = {
        by_symbol[e["target"]]
        for e in graph["edges"]
        if e["source"] == main_node["id"] and e["kind"] == "boots"
    }
    assert {"startWorker", "stopWorker"} <= booted
    assert "initOther" not in booted

    report = check_arch(repo, cache_dir=cache)
    orphan_symbols = {ep["label"] for ep in report.orphan_entrypoints}
    assert "EVENT startWorker" not in orphan_symbols
    assert "EVENT stopWorker" not in orphan_symbols


def test_cross_unit_default_package_fallback_runs_even_when_boot_unit_has_matches(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _write_java(repo, "app", "demo/app/DefaultApp.java", BOOT_DEFAULT_PKG)
    _write_java(repo, "jobs", "demo/app/jobs/SiblingJob.java", SIBLING_SUBPKG)
    _write_java(repo, "apple", "demo/apple/AppleBean.java", SIBLING_PREFIX_COLLISION)

    cache = tmp_path / "cache"
    main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    graph = load_graph(repo / "docs" / "graph.json")
    by_symbol = {n["id"]: n["symbol"] for n in graph["nodes"]}
    main_node = next(
        n
        for n in graph["nodes"]
        if n["metadata"].get("kind") == "process" and n["symbol"] == "main"
    )
    booted = {
        by_symbol[e["target"]]
        for e in graph["edges"]
        if e["source"] == main_node["id"] and e["kind"] == "boots"
    }
    assert {"localInit", "cleanupJob"} <= booted
    assert "appleInit" not in booted


def test_cli_uvicorn_fastapi_lifespan_sidecar_not_orphan_entrypoint(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    whisper = repo / "whisper"
    whisper.mkdir(parents=True)
    (whisper / "app.py").write_text(
        """\
from contextlib import asynccontextmanager
from fastapi import FastAPI


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


def on_add_shutdown() -> None:
    pass


app = FastAPI(title="Sidecar", lifespan=lifespan)
app.add_event_handler("shutdown", on_add_shutdown)


@app.on_event("startup")
async def on_startup() -> None:
    pass
""",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    report = check_arch(repo, cache_dir=cache)
    assert report.orphan_entrypoints == []


def test_e2e_dash_and_underscore_excluded_while_demo_kept() -> None:
    for path in (
        "e2e/login.spec.ts",
        "frontend/e2e/helper.ts",
        "frontend/e2e-demo/record.ts",
        "frontend/e2e_suite/runner.ts",
        "packages/E2E-Regression/spec.ts",
    ):
        assert is_excluded_by_scope(path, None), path
        assert is_test_path(path), path
        assert not in_scope(path, include_tests=False), path

    for kept in (
        "frontend/src/features/demo/BoothDemo.tsx",
        "frontend/src/demo-utils/helper.ts",
    ):
        assert not is_excluded_by_scope(kept, None), kept
        assert not is_test_path(kept), kept
        assert in_scope(kept, include_tests=False), kept
