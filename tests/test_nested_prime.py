"""Tests for nested Maven root auto-discovery and prime_toolchain iteration."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from arch_indexer.core.maven import discover_maven_roots
from arch_indexer.core.toolchain import RuntimeStatus, prime_toolchain


def _mock_maven_runtime() -> tuple[dict[str, RuntimeStatus], MagicMock, list[str]]:
    runtimes = {
        "java": RuntimeStatus("java", True, "21"),
        "mvn": RuntimeStatus("mvn", True, "3.9.6"),
    }
    resolved = MagicMock(env={"JAVA_HOME": "/fake/java"}, mvn_cmd="/usr/bin/mvn")
    return runtimes, resolved, []


def test_discover_maven_roots_single_nested_polyglot(tmp_path: Path) -> None:
    repo = tmp_path / "acp"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "backend" / "module-a").mkdir(parents=True)
    (repo / "backend" / "pom.xml").write_text(
        "<project><modules><module>module-a</module></modules></project>\n",
        encoding="utf-8",
    )
    (repo / "backend" / "module-a" / "pom.xml").write_text("<project/>\n", encoding="utf-8")

    roots = discover_maven_roots(repo)
    assert roots == [(repo / "backend").resolve()]

    with (
        patch(
            "arch_indexer.core.toolchain._prepare_java_runtime",
            return_value=_mock_maven_runtime(),
        ),
        patch(
            "arch_indexer.core.toolchain.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "BUILD SUCCESS\n", ""),
        ) as sub_run,
    ):
        res = prime_toolchain(repo, cache_dir=tmp_path / "cache", maven_args=["-T1C"])

    assert res == {
        "build_tool": "maven",
        "argv": ["/usr/bin/mvn", "-B", "-DskipTests", "clean", "install", "-T1C"],
        "returncode": 0,
        "output": "BUILD SUCCESS\n",
    }
    sub_run.assert_called_once()
    assert sub_run.call_args.kwargs["cwd"] == str((repo / "backend").resolve())


def test_discover_maven_roots_top_level_reactor_avoids_double_priming(tmp_path: Path) -> None:
    repo = tmp_path / "top-reactor"
    (repo / "core").mkdir(parents=True)
    (repo / "api").mkdir(parents=True)
    (repo / "pom.xml").write_text(
        "<project><modules><module>core</module><module>api</module></modules></project>\n",
        encoding="utf-8",
    )
    (repo / "core" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "api" / "pom.xml").write_text("<project/>\n", encoding="utf-8")

    assert discover_maven_roots(repo) == [repo.resolve()]


def test_prime_toolchain_multiple_nested_roots_and_fail_fast(tmp_path: Path) -> None:
    repo = tmp_path / "multi-nested"
    (repo / "services").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)
    (repo / "services" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "backend" / "pom.xml").write_text("<project/>\n", encoding="utf-8")

    assert discover_maven_roots(repo) == [
        (repo / "backend").resolve(),
        (repo / "services").resolve(),
    ]

    with (
        patch(
            "arch_indexer.core.toolchain._prepare_java_runtime",
            return_value=_mock_maven_runtime(),
        ),
        patch(
            "arch_indexer.core.toolchain.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0, "backend ok\n", ""),
                subprocess.CompletedProcess([], 0, "services ok\n", ""),
            ],
        ) as sub_run,
    ):
        res = prime_toolchain(repo, cache_dir=tmp_path / "cache")

    assert res["build_tool"] == "maven"
    assert res["returncode"] == 0
    assert "backend ok" in res["output"]
    assert "services ok" in res["output"]
    assert len(res["roots"]) == 2
    assert [r["root"] for r in res["roots"]] == [
        str((repo / "backend").resolve()),
        str((repo / "services").resolve()),
    ]
    assert [call.kwargs["cwd"] for call in sub_run.call_args_list] == [
        str((repo / "backend").resolve()),
        str((repo / "services").resolve()),
    ]

    with (
        patch(
            "arch_indexer.core.toolchain._prepare_java_runtime",
            return_value=_mock_maven_runtime(),
        ),
        patch(
            "arch_indexer.core.toolchain.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 1, "", "backend failed\n"),
                subprocess.CompletedProcess([], 0, "services ok\n", ""),
            ],
        ) as fail_run,
    ):
        fail_res = prime_toolchain(repo, cache_dir=tmp_path / "cache")

    assert fail_res["returncode"] == 1
    assert "backend failed" in fail_res["output"]
    assert len(fail_res["roots"]) == 1
    fail_run.assert_called_once()


def test_discover_maven_roots_skips_excluded_and_deep_dirs(tmp_path: Path) -> None:
    repo = tmp_path / "skipped"
    (repo / "node_modules").mkdir(parents=True)
    (repo / "node_modules" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "target").mkdir(parents=True)
    (repo / "target" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "a" / "b").mkdir(parents=True)
    (repo / "a" / "b" / "pom.xml").write_text("<project/>\n", encoding="utf-8")

    assert discover_maven_roots(repo) == []
    assert discover_maven_roots(None) == []
    assert discover_maven_roots(tmp_path / "missing") == []

    with pytest.raises(ValueError, match="No pom.xml or Gradle build file"):
        prime_toolchain(repo, cache_dir=tmp_path / "cache")


def test_discover_maven_roots_skips_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "pom.xml").write_text("<project/>\n", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "backend").mkdir(parents=True)
    (repo / "backend" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "current").symlink_to(repo / "backend")
    (repo / "ext").symlink_to(outside)

    assert discover_maven_roots(repo) == [(repo / "backend").resolve()]


def test_prime_toolchain_top_level_gradle_beats_nested_maven(tmp_path: Path) -> None:
    repo = tmp_path / "gradle-with-examples"
    (repo / "examples").mkdir(parents=True)
    (repo / "build.gradle").write_text("plugins { id 'java' }\n", encoding="utf-8")
    (repo / "examples" / "pom.xml").write_text("<project/>\n", encoding="utf-8")

    with (
        patch(
            "arch_indexer.core.toolchain._gradle_launcher",
            return_value=(["/usr/bin/gradle"], {"JAVA_HOME": "/fake/java"}),
        ),
        patch(
            "arch_indexer.core.toolchain.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "BUILD SUCCESSFUL\n", ""),
        ) as sub_run,
    ):
        res = prime_toolchain(repo, cache_dir=tmp_path / "cache")

    assert res["build_tool"] == "gradle"
    assert res["returncode"] == 0
    sub_run.assert_called_once()
    assert sub_run.call_args.kwargs["cwd"] == str(repo.resolve())
