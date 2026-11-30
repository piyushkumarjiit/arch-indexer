# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Gradle Java (Groovy & Kotlin DSL) detection, indexing, parts, deps, and toolchain."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from arch_indexer import scip_pb2
from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_ERROR, EXIT_OK, main
from arch_indexer.dependencies import build_dependencies, discover_manifests
from arch_indexer.indexer import run_index
from arch_indexer.parts import derive_parts
from arch_indexer.plugins.base import FallbackSignal, IndexingTier
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.toolchain import (
    RuntimeStatus,
    UnsafeArchiveError,
    check_host_runtimes,
    detect_languages,
    detect_repo_files,
    ensure_portable_runtimes,
    ensure_toolchain,
    format_status_report,
    get_toolchain_status,
    load_toolchain_manifest,
    prime_toolchain,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _gradle_zip_bytes(entries: list[tuple[str, bytes]] | None = None) -> bytes:
    buf = io.BytesIO()
    items = entries or [("gradle-8.9/bin/gradle", b"#!/bin/sh\necho 'Gradle 8.9'\n")]
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in items:
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o755 << 16) if name.endswith("gradle") else (0o644 << 16)
            zf.writestr(info, data)
    return buf.getvalue()


def _scip_for_files(root: Path, files: list[Path]) -> bytes:
    docs = []
    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        stem = fpath.stem
        docs.append(
            scip_pb2.Document(
                relative_path=rel,
                language="java",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=f"semanticdb maven . . com/example/{stem}#",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 13, 13 + len(stem)],
                    )
                ],
            )
        )
    return scip_pb2.Index(documents=docs).SerializeToString()


def _write_java(path: Path, pkg: str, cls: str, extra: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"package {pkg};\npublic class {cls} {{\n{extra}\n}}\n", encoding="utf-8")
    return path


def test_toolchain_manifest_pins_gradle_runtime() -> None:
    manifest = load_toolchain_manifest()
    gradle = manifest["runtimes"]["gradle"]
    assert gradle["vendor"] == "Gradle"
    assert gradle["version"] == "8.9"
    assert gradle["executable"] == "bin/gradle"
    assert gradle["strip_components"] == 1
    assert gradle["filename"] == "gradle-8.9-bin.zip"
    assert len(gradle["sha256"]) == 64


def test_detect_repo_files_and_languages_for_gradle_variants(tmp_path: Path) -> None:
    assert "java" in detect_languages(FIXTURES_DIR / "java_gradle")

    for build_name in (
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ):
        repo = tmp_path / build_name.replace(".", "_")
        repo.mkdir()
        (repo / build_name).write_text("// gradle\n", encoding="utf-8")
        (repo / "src" / "main" / "java").mkdir(parents=True)
        (repo / "src" / "main" / "java" / "App.java").write_text("class App {}\n", encoding="utf-8")
        matched = detect_repo_files(repo)
        assert build_name in matched["java"]
        assert "java" in detect_languages(repo)


def test_check_host_runtimes_parses_gradle_version(tmp_path: Path) -> None:
    def fake_which(name: str):
        return f"/usr/bin/{name}" if name in ("python3", "node", "java", "mvn", "gradle") else None

    def fake_run(cmd, *args, **kwargs):
        exe = Path(cmd[0]).name
        if exe == "gradle":
            return subprocess.CompletedProcess(
                cmd,
                0,
                "\n------------------------------------------------------------\nGradle 8.7\n",
                "",
            )
        if exe == "mvn":
            return subprocess.CompletedProcess(cmd, 0, "Apache Maven 3.9.6\n", "")
        if exe == "java":
            return subprocess.CompletedProcess(cmd, 0, "", 'openjdk version "21.0.1"\n')
        if exe == "node":
            return subprocess.CompletedProcess(cmd, 0, "v20.11.0\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        patch("arch_indexer.toolchain.shutil.which", side_effect=fake_which),
        patch("arch_indexer.toolchain.subprocess.run", side_effect=fake_run),
    ):
        rts = check_host_runtimes(tmp_path)

    assert rts["gradle"].available is True
    assert rts["gradle"].version == "8.7"
    assert "host Gradle 8.7 < pinned" in rts["gradle"].message


def test_portable_gradle_zip_extraction_and_path_traversal_guard(tmp_path: Path) -> None:
    gradle_bytes = _gradle_zip_bytes()
    manifest = {
        "tools": {},
        "runtimes": {
            "node_min_version": "18.0.0",
            "java_min_version": "17",
            "gradle": {
                "vendor": "Gradle",
                "version": "8.9",
                "install_name": "gradle-8.9-test",
                "strip_components": 1,
                "executable": "bin/gradle",
                "filename": "gradle-8.9-bin.zip",
                "url": "https://example.com/gradle-8.9-bin.zip",
                "sha256": hashlib.sha256(gradle_bytes).hexdigest(),
            },
        },
    }
    cache = tmp_path / "cache"
    with patch("urllib.request.urlopen", return_value=io.BytesIO(gradle_bytes)):
        installed = ensure_portable_runtimes(cache, kinds=("gradle",), manifest=manifest)
    exe = installed["gradle"].executable
    assert exe.is_file()
    assert exe.stat().st_mode & stat.S_IXUSR

    bad_zip = _gradle_zip_bytes([("gradle-8.9/../../escaped.txt", b"bad")])
    bad_manifest = {
        "tools": {},
        "runtimes": {
            "gradle": {
                **manifest["runtimes"]["gradle"],
                "sha256": hashlib.sha256(bad_zip).hexdigest(),
            }
        },
    }
    with (
        patch("urllib.request.urlopen", return_value=io.BytesIO(bad_zip)),
        pytest.raises(UnsafeArchiveError),
    ):
        ensure_portable_runtimes(tmp_path / "bad_cache", kinds=("gradle",), manifest=bad_manifest)


def test_ensure_toolchain_gradle_repo_skips_maven_warning_and_fetches_gradle(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "gradle_repo"
    shutil.copytree(FIXTURES_DIR / "java_gradle", repo)
    cache = tmp_path / "cache"
    gradle_bytes = _gradle_zip_bytes()

    manifest = load_toolchain_manifest()
    manifest["runtimes"]["gradle"] = {
        "vendor": "Gradle",
        "version": "8.9",
        "install_name": "gradle-8.9-test",
        "strip_components": 1,
        "executable": "bin/gradle",
        "filename": "gradle-8.9-bin.zip",
        "url": "https://example.com/gradle-8.9-bin.zip",
        "sha256": hashlib.sha256(gradle_bytes).hexdigest(),
    }
    manifest["tools"]["coursier"]["url"] = "https://example.com/coursier.jar"
    coursier_bytes = b"coursier-jar"
    manifest["tools"]["coursier"]["sha256"] = hashlib.sha256(coursier_bytes).hexdigest()

    rts = {
        "python": RuntimeStatus("python", True, "3.12.0"),
        "node": RuntimeStatus("node", True, "v20.0.0"),
        "java": RuntimeStatus("java", True, "21"),
        "mvn": RuntimeStatus("mvn", False, message="mvn executable not found in PATH"),
        "gradle": RuntimeStatus("gradle", False, message="gradle executable not found in PATH"),
    }

    def opener(req, timeout=None):
        url = str(getattr(req, "full_url", req))
        if url.endswith("gradle-8.9-bin.zip"):
            return io.BytesIO(gradle_bytes)
        if url.endswith("coursier.jar"):
            return io.BytesIO(coursier_bytes)
        raise AssertionError(f"unexpected URL {url}")

    def fake_run(cmd, *args, **kwargs):
        if "bootstrap" in cmd:
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_text("#!/bin/sh\n", encoding="utf-8")
            out.chmod(0o755)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        patch("arch_indexer.toolchain.load_toolchain_manifest", return_value=manifest),
        patch("arch_indexer.toolchain.check_host_runtimes", return_value=rts),
        patch("arch_indexer.toolchain.subprocess.run", side_effect=fake_run),
        patch("urllib.request.urlopen", side_effect=opener),
    ):
        res = ensure_toolchain(repo, cache_dir=cache, fetch_runtime=True)

    assert not any("Maven runtime unavailable" in w for w in res["warnings"])
    assert any(
        line.startswith("gradle: portable runtime 8.9 (downloaded)") for line in res["runtimes"]
    )
    assert "scip-java" in res["installed"]

    # With ./gradlew present, portable gradle is not downloaded and no gradle warning is emitted.
    (repo / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    cache2 = tmp_path / "cache2"
    with (
        patch("arch_indexer.toolchain.load_toolchain_manifest", return_value=manifest),
        patch("arch_indexer.toolchain.check_host_runtimes", return_value=rts),
        patch("arch_indexer.toolchain.subprocess.run", side_effect=fake_run),
        patch("urllib.request.urlopen", side_effect=opener) as mock_open,
    ):
        res2 = ensure_toolchain(repo, cache_dir=cache2, fetch_runtime=True)

    assert res2["warnings"] == []
    assert not any(
        str(getattr(c.args[0], "full_url", "")).endswith("gradle-8.9-bin.zip")
        for c in mock_open.call_args_list
    )


def test_format_status_report_includes_gradle(tmp_path: Path) -> None:
    repo = FIXTURES_DIR / "java_gradle"
    report = get_toolchain_status(repo, cache_dir=tmp_path / "cache")
    text = format_status_report(report)
    assert "gradle  :" in text


def test_java_plugin_detects_single_and_multiproject_gradle_builds(tmp_path: Path) -> None:
    plugin = JavaPlugin()

    # 1. Fixture (single Kotlin DSL project with settings.gradle.kts)
    units = plugin.detect(FIXTURES_DIR / "java_gradle")
    assert len(units) == 1
    assert units[0].unit_id == "java:root"
    assert units[0].name == "gradle-demo"
    assert units[0].metadata == {
        "build_tool": "gradle",
        "gradle_root": ".",
        "gradle": "build.gradle.kts",
    }

    # 2. Multi-project Gradle build (one with build.gradle.kts, one with only settings include)
    multi = tmp_path / "multi"
    multi.mkdir()
    (multi / "settings.gradle.kts").write_text(
        'rootProject.name = "shop"\ninclude(":api", ":core")\n', encoding="utf-8"
    )
    (multi / "build.gradle.kts").write_text('subprojects { apply(plugin = "java") }\n')
    (multi / "api").mkdir()
    (multi / "api" / "build.gradle.kts").write_text(
        'dependencies { implementation(project(":core")) }\n'
    )
    _write_java(multi / "api" / "src" / "main" / "java" / "shop" / "Api.java", "shop.api", "Api")
    _write_java(
        multi / "core" / "src" / "main" / "java" / "shop" / "Core.java", "shop.core", "Core"
    )

    m_units = plugin.detect(multi)
    by_id = {u.unit_id: u for u in m_units}
    assert sorted(by_id) == ["java:api", "java:core"]
    assert by_id["java:api"].metadata == {
        "build_tool": "gradle",
        "gradle_root": ".",
        "gradle": "api/build.gradle.kts",
        "gradle_project": ":api",
    }
    assert by_id["java:core"].metadata == {
        "build_tool": "gradle",
        "gradle_root": ".",
        "gradle_project": ":core",
    }

    # 3. Mixed Maven + Gradle repo
    mixed = tmp_path / "mixed"
    (mixed / "svc-mvn").mkdir(parents=True)
    (mixed / "svc-mvn" / "pom.xml").write_text(
        "<project><artifactId>svc-mvn</artifactId></project>"
    )
    _write_java(mixed / "svc-mvn" / "src" / "main" / "java" / "a" / "A.java", "a", "A")
    (mixed / "svc-gradle").mkdir(parents=True)
    (mixed / "svc-gradle" / "build.gradle").write_text("plugins { id 'java' }\n")
    _write_java(mixed / "svc-gradle" / "src" / "main" / "java" / "b" / "B.java", "b", "B")

    mix_units = {u.unit_id: u for u in plugin.detect(mixed)}
    assert mix_units["java:svc-mvn"].metadata == {"pom": "svc-mvn/pom.xml"}
    assert mix_units["java:svc-gradle"].metadata["build_tool"] == "gradle"


def test_gradle_tier1_single_and_multiproject_and_fallback(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "multi"
    repo.mkdir()
    multi_root = repo
    (multi_root / "settings.gradle.kts").write_text(
        'include(":alpha", ":beta")\n', encoding="utf-8"
    )
    (multi_root / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (multi_root / "alpha").mkdir()
    (multi_root / "alpha" / "build.gradle.kts").write_text("plugins { java }\n")
    a_java = _write_java(
        multi_root / "alpha" / "src" / "main" / "java" / "com" / "example" / "Alpha.java",
        "com.example",
        "Alpha",
    )
    b_java = _write_java(
        multi_root / "beta" / "src" / "main" / "java" / "com" / "example" / "Beta.java",
        "com.example",
        "Beta",
    )

    plugin = JavaPlugin()
    units = plugin.detect(repo)
    launcher = tmp_path / "scip-java"
    launcher.touch()
    # Notice mvn and gradle are BOTH unavailable on host, yet gradlew satisfies Gradle tooling!
    mock_rt = {
        "java": MagicMock(available=True),
        "mvn": MagicMock(available=False, message="no mvn"),
        "gradle": MagicMock(available=False, message="no gradle"),
    }
    calls: list[tuple[list[str], Path]] = []

    def stub_run(cmd, cwd, **kwargs):
        calls.append((list(cmd), Path(cwd)))
        out = Path(cmd[cmd.index("--output") + 1])
        out.write_bytes(_scip_for_files(repo, [a_java, b_java]))
        return MagicMock(returncode=0, stderr="", stdout="")

    limits = {
        "cache_dir": tmp_path / "cache",
        "scip_tmp_dir": tmp_path / "scip-tmp",
        "unit_timeout_sec": 30,
        "include_tests": True,
        "gradle_args": ["--stacktrace"],
    }
    (tmp_path / "scip-tmp").mkdir()

    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
        patch("subprocess.run", side_effect=stub_run),
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        plugin.prepare_tier1(units, limits)
        results = [plugin.index_unit_tier1(u, limits) for u in units]

    assert len(calls) == 1
    cmd, cwd = calls[0]
    assert cwd == repo
    assert "--build-tool=gradle" in cmd
    goals = cmd[cmd.index("--") + 1 :]
    assert goals == [
        "--no-daemon",
        "clean",
        "compileJava",
        "compileTestJava",
        "--offline",
        "--stacktrace",
    ]
    assert all(r.tier == IndexingTier.TIER1 for r in results)
    assert not list((tmp_path / "scip-tmp").glob("*.scip"))

    # Partial root failure / omission falls back to per-subproject runs cleanly
    calls.clear()

    def partial_stub(cmd, cwd, **kwargs):
        calls.append((list(cmd), Path(cwd)))
        out = Path(cmd[cmd.index("--output") + 1])
        if Path(cwd) == repo and ":beta:compileJava" not in cmd:
            # Root multi-project build omits beta
            out.write_bytes(_scip_for_files(repo, [a_java]))
        else:
            out.write_bytes(_scip_for_files(repo, [b_java]))
        return MagicMock(returncode=0, stderr="", stdout="")

    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
        patch("subprocess.run", side_effect=partial_stub),
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        plugin.prepare_tier1(
            units,
            {
                "cache_dir": tmp_path / "c2",
                "scip_tmp_dir": tmp_path / "scip-tmp",
                "gradle_online": True,
            },
        )
        res2 = [
            plugin.index_unit_tier1(
                u,
                {
                    "cache_dir": tmp_path / "c2",
                    "scip_tmp_dir": tmp_path / "scip-tmp",
                    "gradle_online": True,
                },
            )
            for u in units
        ]

    assert len(calls) == 2
    assert ":beta:compileJava" in calls[1][0]
    assert "--offline" not in calls[1][0]
    assert all(r.tier == IndexingTier.TIER1 for r in res2)
    assert "java:beta" in capsys.readouterr().err


def test_gradle_subproject_with_build_file_falls_back_from_gradle_root(tmp_path: Path) -> None:
    """An omitted subproject build-file fallback runs at the root the wrapper was verified in."""
    repo = tmp_path / "shop"
    repo.mkdir()
    (repo / "settings.gradle.kts").write_text('include(":api", ":lib")\n', encoding="utf-8")
    (repo / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    for sub in ("api", "lib"):
        (repo / sub).mkdir()
        (repo / sub / "build.gradle.kts").write_text("plugins { java }\n", encoding="utf-8")
    api_java = _write_java(
        repo / "api" / "src" / "main" / "java" / "com" / "example" / "Api.java",
        "com.example",
        "Api",
    )
    lib_java = _write_java(
        repo / "lib" / "src" / "main" / "java" / "com" / "example" / "Lib.java",
        "com.example",
        "Lib",
    )

    plugin = JavaPlugin()
    units = plugin.detect(repo)
    assert [u.unit_id for u in units] == ["java:api", "java:lib"]
    launcher = tmp_path / "scip-java"
    launcher.touch()
    # Wrapper-only repository: gradlew at the settings root satisfies Gradle tooling.
    mock_rt = {
        "java": MagicMock(available=True),
        "mvn": MagicMock(available=False, message="no mvn"),
        "gradle": MagicMock(available=False, message="no gradle"),
    }
    calls: list[tuple[list[str], Path]] = []

    def stub_run(cmd, cwd, **kwargs):
        calls.append((list(cmd), Path(cwd)))
        out = Path(cmd[cmd.index("--output") + 1])
        # The root run omits api, so api alone must fall back to a per-subproject run.
        emitted = [lib_java, api_java] if ":api:" in " ".join(cmd) else [lib_java]
        out.write_bytes(_scip_for_files(repo, emitted))
        return MagicMock(returncode=0, stderr="", stdout="")

    limits = {"cache_dir": tmp_path / "cache", "scip_tmp_dir": tmp_path / "scip-tmp"}
    (tmp_path / "scip-tmp").mkdir()

    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
        patch("subprocess.run", side_effect=stub_run),
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        plugin.prepare_tier1(units, limits)
        results = [plugin.index_unit_tier1(u, limits) for u in units]

    assert len(calls) == 2
    root_cmd, root_cwd = calls[0]
    assert root_cwd == repo
    assert ":api:" not in " ".join(root_cmd)
    cmd, cwd = calls[1]
    assert cwd == repo
    assert cmd[cmd.index("--") + 1 :] == [
        "--no-daemon",
        ":api:clean",
        ":api:compileJava",
        "--offline",
    ]
    assert all(r.tier == IndexingTier.TIER1 for r in results)


def test_gradle_failure_classification(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "java_gradle", repo)
    plugin = JavaPlugin()
    unit = plugin.detect(repo)[0]
    launcher = tmp_path / "scip-java"
    launcher.touch()
    mock_rt = {"java": MagicMock(available=True), "gradle": MagicMock(available=True)}
    limits = {"cache_dir": tmp_path / "c", "scip_tmp_dir": tmp_path / "t"}
    (tmp_path / "t").mkdir()

    def failing(stderr: str, rc: int = 1):
        return MagicMock(returncode=rc, stderr=stderr, stdout="")

    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        with patch(
            "subprocess.run",
            return_value=failing(
                "* What went wrong:\n"
                "Could not resolve all files for configuration ':compileClasspath'.\n"
                "> No cached version of org.foo:bar:1.0 available for offline mode.\n"
            ),
        ):
            sig = plugin.index_unit_tier1(unit, limits)
            assert isinstance(sig, FallbackSignal)
            assert sig.reason == "gradle_unresolved_artifact"
            assert "Could not resolve all files" in sig.message

        with patch(
            "subprocess.run",
            return_value=failing("java.lang.OutOfMemoryError: Java heap space", rc=137),
        ):
            sig_oom = plugin.index_unit_tier1(unit, limits)
            assert isinstance(sig_oom, FallbackSignal)
            assert sig_oom.reason == "oom_limit"

        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("scip-java", 30)):
            sig_to = plugin.index_unit_tier1(unit, limits)
            assert isinstance(sig_to, FallbackSignal)
            assert sig_to.reason == "timeout"


def test_gradle_tier2_end_to_end_parts_and_dependencies(tmp_path: Path) -> None:
    repo = tmp_path / "gradle_app"
    repo.mkdir()
    (repo / "settings.gradle.kts").write_text(
        'rootProject.name = "acme"\ninclude(":api-boot", ":lib-core")\n', encoding="utf-8"
    )
    (repo / "gradle").mkdir()
    (repo / "gradle" / "libs.versions.toml").write_text(
        '[libraries]\nstripe = "com.stripe:stripe-java:24.0.0"\n', encoding="utf-8"
    )
    (repo / "api-boot").mkdir()
    (repo / "api-boot" / "build.gradle.kts").write_text(
        "dependencies {\n"
        '  implementation("org.springframework.boot:spring-boot-starter-web:3.2.0")\n'
        '  implementation(project(":lib-core"))\n'
        "}\n",
        encoding="utf-8",
    )
    (repo / "lib-core").mkdir()
    (repo / "lib-core" / "build.gradle").write_text(
        "dependencies {\n"
        "  implementation group: 'org.postgresql', name: 'postgresql', version: '42.7.0'\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "api-boot" / "src" / "main" / "java" / "com" / "acme" / "api").mkdir(parents=True)
    (
        repo
        / "api-boot"
        / "src"
        / "main"
        / "java"
        / "com"
        / "acme"
        / "api"
        / "OrderController.java"
    ).write_text(
        "package com.acme.api;\n"
        "import org.springframework.web.bind.annotation.GetMapping;\n"
        "import org.springframework.web.bind.annotation.RestController;\n"
        "@RestController\n"
        "public class OrderController {\n"
        '    @GetMapping("/orders") public String list() { return "ok"; }\n'
        "}\n",
        encoding="utf-8",
    )
    _write_java(
        repo / "lib-core" / "src" / "main" / "java" / "com" / "acme" / "core" / "Store.java",
        "com.acme.core",
        "Store",
    )

    cache = tmp_path / "cache"
    assert run_index(repo, offline=True, cache_dir=cache) == EXIT_DELTA_DETECTED

    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    deps = json.loads((repo / "docs" / "arch" / "dependencies.json").read_text(encoding="utf-8"))
    overview = json.loads((repo / "docs" / "arch" / "overview.json").read_text(encoding="utf-8"))

    assert sorted(m["name"] for m in graph["modules"]) == ["api-boot", "lib-core"]
    assert any(n["kind"] == "entrypoint" and n["label"] == "GET /orders" for n in graph["nodes"])
    pkg_names = {p["package"] for p in deps["packages"]}
    assert "org.springframework.boot.spring-boot-starter-web" in pkg_names
    assert "org.postgresql.postgresql" in pkg_names
    assert "com.stripe.stripe-java" in pkg_names
    assert ":lib-core" not in pkg_names

    part_kinds = {p["name"]: p["kind"] for p in overview["parts"]}
    assert part_kinds["api-boot"] == "service"
    assert part_kinds["shared"] == "library"

    # Also verify derive_parts directly recognizes multi-project Gradle parents.
    parts = derive_parts(
        graph["files"],
        graph["modules"],
        [n for n in graph["nodes"] if n["kind"] == "entrypoint"],
        [],
        repo,
    )
    assert {p["name"] for p in parts} == {"api-boot", "shared"}

    # Verify discover_manifests finds Gradle build files and version catalog.
    discovered = {
        rel
        for rel, _ in discover_manifests(
            repo,
            ["api-boot/build.gradle.kts", "lib-core/build.gradle", "gradle/libs.versions.toml"],
        )
    }
    assert discovered == {
        "api-boot/build.gradle.kts",
        "lib-core/build.gradle",
        "gradle/libs.versions.toml",
    }
    built = build_dependencies([], [], discover_manifests(repo, sorted(discovered)))
    assert len(built["packages"]) == 3


def test_incremental_gradle_manifest_hashing(tmp_path: Path) -> None:
    repo = tmp_path / "inc_gradle"
    repo.mkdir()
    (repo / "settings.gradle.kts").write_text('include(":alpha", ":beta")\n', encoding="utf-8")
    (repo / "gradle.properties").write_text("org.gradle.jvmargs=-Xmx1g\n", encoding="utf-8")
    (repo / "alpha").mkdir()
    (repo / "alpha" / "build.gradle.kts").write_text("plugins { java }\n", encoding="utf-8")
    (repo / "beta").mkdir()
    (repo / "beta" / "build.gradle.kts").write_text("plugins { java }\n", encoding="utf-8")
    a_java = _write_java(repo / "alpha" / "src" / "main" / "java" / "demo" / "A.java", "demo", "A")
    b_java = _write_java(repo / "beta" / "src" / "main" / "java" / "demo" / "B.java", "demo", "B")

    cache = tmp_path / "cache"
    launcher = tmp_path / "scip-java"
    launcher.touch()
    mock_rt = {"java": MagicMock(available=True), "gradle": MagicMock(available=True)}
    calls: list[tuple[Path, list[str]]] = []
    real_run = subprocess.run

    def stub_run(cmd, cwd=None, **kwargs):
        if cmd[0] != str(launcher):
            return real_run(cmd, cwd=cwd, **kwargs)
        cwd_path = Path(cwd)
        gradle_argv = list(cmd[cmd.index("--") + 1 :])
        calls.append((cwd_path, gradle_argv))
        out = Path(cmd[cmd.index("--output") + 1])
        files = [a_java, b_java] if ":alpha:" not in " ".join(gradle_argv) else [a_java]
        out.write_bytes(_scip_for_files(repo, files))
        return MagicMock(returncode=0, stderr="", stdout="")

    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
        patch("subprocess.run", side_effect=stub_run),
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        assert run_index(repo, offline=True, cache_dir=cache) == EXIT_DELTA_DETECTED
        assert [cwd for cwd, _ in calls] == [repo]
        assert ":alpha:" not in " ".join(calls[0][1])

        # No-change run invokes zero scip-java calls
        calls.clear()
        assert run_index(repo, offline=True, cache_dir=cache) == EXIT_DELTA_DETECTED
        assert calls == []

        # Edit alpha/build.gradle.kts -> only alpha runs, at the Gradle root
        (repo / "alpha" / "build.gradle.kts").write_text(
            "plugins { java }\n// bump\n", encoding="utf-8"
        )
        calls.clear()
        assert run_index(repo, offline=True, cache_dir=cache) == EXIT_DELTA_DETECTED
        assert [cwd for cwd, _ in calls] == [repo]
        assert ":alpha:compileJava" in calls[0][1]
        assert ":beta:" not in " ".join(calls[0][1])

        # Edit gradle.properties -> both units affected -> multi-project root runs once
        (repo / "gradle.properties").write_text("org.gradle.jvmargs=-Xmx2g\n", encoding="utf-8")
        calls.clear()
        assert run_index(repo, offline=True, cache_dir=cache) == EXIT_DELTA_DETECTED
        assert [cwd for cwd, _ in calls] == [repo]
        assert ":alpha:" not in " ".join(calls[0][1])
        assert ":beta:" not in " ".join(calls[0][1])


def test_prime_toolchain_and_cli_gradle_flags(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "prime_gradle"
    shutil.copytree(FIXTURES_DIR / "java_gradle", repo)
    (repo / "gradlew").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (repo / "gradlew").chmod(0o755)
    cache = tmp_path / "cache"

    mock_rt = {"java": RuntimeStatus("java", True, "21"), "gradle": RuntimeStatus("gradle", False)}
    with (
        patch(
            "arch_indexer.toolchain._prepare_java_runtime",
            return_value=(mock_rt, MagicMock(env={}, gradle_cmd=None), []),
        ),
        patch(
            "arch_indexer.toolchain.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "BUILD SUCCESSFUL\n", ""),
        ) as sub_run,
    ):
        res = prime_toolchain(repo, cache_dir=cache, gradle_args=["--info"])

    assert res["build_tool"] == "gradle"
    assert res["argv"] == [str(repo / "gradlew"), "--no-daemon", "classes", "testClasses", "--info"]
    sub_run.assert_called_once()

    # CLI forwarding for index --gradle-arg and --gradle-online
    with (
        patch("arch_indexer.cli.ensure_toolchain"),
        patch("arch_indexer.cli.run_index", return_value=EXIT_DELTA_DETECTED) as mock_index,
    ):
        code = main(
            [
                "index",
                str(repo),
                "--cache-dir",
                str(cache),
                "--gradle-arg=--refresh-dependencies",
                "--gradle-arg=--info",
                "--gradle-online",
            ]
        )
    assert code == EXIT_DELTA_DETECTED
    assert mock_index.call_args.kwargs["gradle_args"] == ["--refresh-dependencies", "--info"]
    assert mock_index.call_args.kwargs["gradle_online"] is True

    # CLI toolchain prime for Gradle
    with patch(
        "arch_indexer.cli.prime_toolchain",
        return_value={
            "build_tool": "gradle",
            "argv": ["./gradlew", "--no-daemon", "classes", "testClasses"],
            "returncode": 0,
            "output": "",
        },
    ) as mock_prime:
        assert main(["toolchain", "prime", "--repo", str(repo), "--gradle-arg=--info"]) == EXIT_OK
    assert mock_prime.call_args.kwargs["gradle_args"] == ["--info"]
    assert "Gradle prime completed" in capsys.readouterr().out

    # Prime fails cleanly when repo has neither pom.xml nor Gradle build files
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="No pom.xml or Gradle build file"):
        prime_toolchain(empty, cache_dir=cache)
    assert main(["toolchain", "prime", "--repo", str(empty)]) == EXIT_ERROR
