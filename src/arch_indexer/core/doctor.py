# SPDX-License-Identifier: FSL-1.1-ALv2
"""Repository readiness diagnostics wrapping toolchain status and local deps."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import Any

from arch_indexer.core.toolchain import (
    OPTIONAL_DATAFLOW_TOOLS,
    ToolchainStatusReport,
    get_toolchain_status,
)

_LANG_TO_TOOL: dict[str, str] = {
    "python": "scip-python",
    "typescript": "scip-typescript",
    "javascript": "scip-typescript",
    "java": "scip-java",
    "go": "scip-go",
    "csharp": "scip-dotnet",
    "rust": "rust-analyzer",
}

_ENSURE_MANAGED_TOOLS = frozenset({"scip-python", "scip-typescript", "scip-java", "scip-go"})

_LANG_TO_RUNTIME: dict[str, str] = {
    "python": "node",
    "typescript": "node",
    "javascript": "node",
    "java": "java",
    "go": "go",
    "csharp": "dotnet",
    "rust": "cargo",
}


def _check_node_modules(repo: Path, active_langs: set[str]) -> list[dict[str, Any]]:
    if not ({"typescript", "javascript"} & active_langs or (repo / "package.json").is_file()):
        return []
    lang = "typescript" if "typescript" in active_langs else "javascript"
    if (repo / "node_modules").is_dir():
        return [
            {
                "language": lang,
                "name": "node_modules",
                "ready": True,
                "message": "node_modules directory present",
                "fix": None,
            }
        ]
    if (repo / "pnpm-lock.yaml").is_file():
        fix = "pnpm install"
    elif (repo / "yarn.lock").is_file():
        fix = "yarn install"
    elif (repo / "package-lock.json").is_file():
        fix = "npm ci"
    else:
        fix = "npm install"
    return [
        {
            "language": lang,
            "name": "node_modules",
            "ready": False,
            "message": "node_modules directory missing",
            "fix": fix,
        }
    ]


def _check_python_venv(repo: Path, active_langs: set[str]) -> list[dict[str, Any]]:
    if "python" not in active_langs:
        return []
    has_local = (repo / ".venv").is_dir() or (repo / "venv").is_dir()
    venv_env = os.environ.get("VIRTUAL_ENV") or os.environ.get("CONDA_PREFIX")
    has_active = bool(venv_env and Path(venv_env).is_dir())
    if has_local or has_active:
        return [
            {
                "language": "python",
                "name": "python_venv",
                "ready": True,
                "message": "Python virtual environment present",
                "fix": None,
            }
        ]
    fix = (
        "uv sync"
        if (repo / "uv.lock").is_file()
        else "python3 -m venv .venv && .venv/bin/pip install -e ."
    )
    return [
        {
            "language": "python",
            "name": "python_venv",
            "ready": False,
            "message": "No local .venv/venv or active VIRTUAL_ENV found",
            "fix": fix,
        }
    ]


def _check_go_mod(repo: Path, active_langs: set[str]) -> list[dict[str, Any]]:
    if "go" not in active_langs:
        return []
    if (repo / "go.mod").is_file():
        return [
            {
                "language": "go",
                "name": "go.mod",
                "ready": True,
                "message": "go.mod present",
                "fix": None,
            }
        ]
    return [
        {
            "language": "go",
            "name": "go.mod",
            "ready": False,
            "message": "go.mod missing in repository root",
            "fix": "go mod init example.com/app",
        }
    ]


def _check_java_build(
    repo: Path, active_langs: set[str], runtimes: dict[str, Any]
) -> list[dict[str, Any]]:
    if "java" not in active_langs and not (
        (repo / "pom.xml").is_file()
        or (repo / "build.gradle").is_file()
        or (repo / "build.gradle.kts").is_file()
    ):
        return []

    deps: list[dict[str, Any]] = []
    home = Path.home()

    if (repo / "pom.xml").is_file():
        mvn_ok = (
            bool(runtimes.get("mvn") and runtimes["mvn"].available) or (repo / "mvnw").is_file()
        )
        m2_ok = (home / ".m2" / "repository").is_dir()
        if mvn_ok and m2_ok:
            deps.append(
                {
                    "language": "java",
                    "name": "maven_deps",
                    "ready": True,
                    "message": "Maven build tool and ~/.m2/repository present",
                    "fix": None,
                }
            )
        else:
            deps.append(
                {
                    "language": "java",
                    "name": "maven_deps",
                    "ready": False,
                    "message": "Maven runtime/wrapper or ~/.m2/repository cache missing",
                    "fix": f"arch-indexer toolchain prime --repo {shlex.quote(str(repo))}",
                }
            )

    has_gradle = any(
        (repo / f).is_file()
        for f in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    )
    if has_gradle:
        gradle_ok = (
            bool(runtimes.get("gradle") and runtimes["gradle"].available)
            or (repo / "gradlew").is_file()
        )
        gradle_cache_ok = (home / ".gradle" / "caches").is_dir() or (home / ".gradle").is_dir()
        if gradle_ok and gradle_cache_ok:
            deps.append(
                {
                    "language": "java",
                    "name": "gradle_deps",
                    "ready": True,
                    "message": "Gradle build tool and ~/.gradle cache present",
                    "fix": None,
                }
            )
        else:
            deps.append(
                {
                    "language": "java",
                    "name": "gradle_deps",
                    "ready": False,
                    "message": "Gradle runtime/wrapper or ~/.gradle cache missing",
                    "fix": f"arch-indexer toolchain prime --repo {shlex.quote(str(repo))}",
                }
            )

    return deps


def _collect_fix_commands(
    report: ToolchainStatusReport, dependencies: list[dict[str, Any]]
) -> list[str]:
    fixes: list[str] = []
    seen: set[str] = set()

    def _add(cmd: str | None) -> None:
        if cmd and cmd not in seen:
            seen.add(cmd)
            fixes.append(cmd)

    missing_tools = [
        _LANG_TO_TOOL[lang]
        for lang in report.detected_languages
        if lang in _LANG_TO_TOOL
        and _LANG_TO_TOOL[lang] in _ENSURE_MANAGED_TOOLS
        and report.tools.get(_LANG_TO_TOOL[lang]) is not None
        and not report.tools[_LANG_TO_TOOL[lang]].installed
    ]
    if missing_tools:
        _add(f"arch-indexer toolchain ensure --repo {shlex.quote(str(report.repo_path))}")

    for dep in dependencies:
        if not dep.get("ready"):
            _add(dep.get("fix"))

    return fixes


def run_doctor(repo_path: str | Path, *, cache_dir: str | Path | None = None) -> dict[str, Any]:
    """Run toolchain and repository dependency readiness diagnostics."""
    report = get_toolchain_status(repo_path, cache_dir=cache_dir)
    repo = report.repo_path
    active_langs = set(report.detected_languages)

    dependencies: list[dict[str, Any]] = []
    dependencies.extend(_check_node_modules(repo, active_langs))
    dependencies.extend(_check_python_venv(repo, active_langs))
    dependencies.extend(_check_go_mod(repo, active_langs))
    dependencies.extend(_check_java_build(repo, active_langs, report.runtimes))

    fix_commands = _collect_fix_commands(report, dependencies)
    capabilities: dict[str, str] = {}
    for lang in report.detected_languages:
        tool_name = _LANG_TO_TOOL.get(lang)
        if not tool_name:
            continue
        rt_name = _LANG_TO_RUNTIME.get(lang)
        rt_ok = (
            True
            if not rt_name
            else bool(report.runtimes.get(rt_name) and report.runtimes[rt_name].available)
        )
        tool_ok = bool(report.tools.get(tool_name) and report.tools[tool_name].installed)
        capabilities[lang] = "tier1" if (rt_ok and tool_ok) else "tier2"

    return {
        "repo_path": str(repo),
        "cache_dir": str(report.cache_dir),
        "detected_languages": list(report.detected_languages),
        "capabilities": capabilities,
        "runtimes": {
            name: {
                "available": rt.available,
                "version": rt.version,
                "min_version": rt.min_version,
                "required": rt.required,
                "pinned_version": rt.pinned_version,
                "message": rt.message,
            }
            for name, rt in report.runtimes.items()
        },
        "tools": {
            name: {
                "installed": ts.installed,
                "pinned_version": ts.pinned_version,
                "install_path": str(ts.install_path) if ts.install_path else None,
                "message": ts.message,
            }
            for name, ts in report.tools.items()
        },
        "dependencies": dependencies,
        "fix_commands": fix_commands,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Format doctor diagnostics dict as readable text output."""
    lines = [
        f"Target Repository: {report['repo_path']}",
        f"Cache Directory:   {report['cache_dir']}",
        "",
        "Detected Languages:",
    ]
    caps = report.get("capabilities", {})
    for lang in report.get("detected_languages", []):
        cap = caps.get(lang)
        lines.append(f"  - {lang} ({cap})" if cap else f"  - {lang}")

    lines.append("")
    lines.append("Runtimes:")
    for name, rt in report.get("runtimes", {}).items():
        ver = rt.get("version") or "not found"
        status = "OK" if rt.get("available") else f"MISSING ({rt.get('message') or 'unavailable'})"
        lines.append(f"  - {name:8}: {ver} -> {status}")

    lines.append("")
    lines.append("Tier 1 Indexer Tools:")
    tools = report.get("tools", {})
    for name, ts in tools.items():
        if name in OPTIONAL_DATAFLOW_TOOLS:
            continue
        state = "INSTALLED" if ts.get("installed") else "MISSING"
        lines.append(f"  - {name:16}: {state}")

    optional_tools = [
        (name, tools[name]) for name in sorted(OPTIONAL_DATAFLOW_TOOLS) if name in tools
    ]
    if optional_tools:
        lines.append("")
        lines.append("Optional Dataflow Engines:")
        for name, ts in optional_tools:
            state = "INSTALLED" if ts.get("installed") else "NOT INSTALLED"
            lines.append(f"  - {name:16}: {state}")

    deps = report.get("dependencies", [])
    if deps:
        lines.append("")
        lines.append("Repository Dependencies:")
        for dep in deps:
            state = "READY" if dep.get("ready") else "MISSING"
            lines.append(f"  - [{dep['language']}] {dep['name']}: {state} ({dep['message']})")

    fixes = report.get("fix_commands", [])
    if fixes:
        lines.append("")
        lines.append("Suggested Fix Commands:")
        for cmd in fixes:
            lines.append(f"  $ {cmd}")

    return "\n".join(lines)
