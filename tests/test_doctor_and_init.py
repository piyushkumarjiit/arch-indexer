# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import json
import os
import shlex
import socket
import stat
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.cli import EXIT_OK, build_parser, main


def _pin_clean_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    bin_dir: Path | None = None,
) -> tuple[Path, Path]:
    """Pin PATH, HOME, cache_dir, and clear VIRTUAL_ENV for deterministic tests."""
    if bin_dir is None:
        bin_dir = tmp_path / "empty-bin"
        bin_dir.mkdir(exist_ok=True)
    home_dir = tmp_path / "empty-home"
    home_dir.mkdir(exist_ok=True)
    cache_dir = tmp_path / "empty-cache"
    cache_dir.mkdir(exist_ok=True)

    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.delenv("CONDA_PREFIX", raising=False)
    return cache_dir, home_dir


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _find_dep(
    dependencies: list[dict[str, Any]],
    *,
    language: str,
    name_substr: str,
) -> dict[str, Any]:
    """Find a dependency readiness entry by language and substring of its name/check."""
    for item in dependencies:
        if item.get("language") != language:
            continue
        label = str(item.get("name", "")).lower()
        if name_substr.lower() in label:
            return item
    raise AssertionError(
        f"Expected dependency entry for language={language!r} matching {name_substr!r}; "
        f"got {dependencies!r}"
    )


def _assert_one_line_cmd(cmd: Any) -> str:
    assert isinstance(cmd, str) and cmd.strip(), f"Expected non-empty fix command, got {cmd!r}"
    assert "\n" not in cmd.strip(), f"Fix command must be a single line, got {cmd!r}"
    return cmd.strip()


# ---------------------------------------------------------------------------
# doctor: wrapping get_toolchain_status + repo dependency readiness
# ---------------------------------------------------------------------------


def test_doctor_wraps_get_toolchain_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from arch_indexer.core import doctor as doctor_mod
    from arch_indexer.core import toolchain as toolchain_mod

    repo = tmp_path / "ts-repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "demo", "version": "1.0.0"}\n', encoding="utf-8")
    (repo / "src" / "index.ts").write_text("export const x: number = 1;\n", encoding="utf-8")

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    real_get_status = toolchain_mod.get_toolchain_status
    calls: list[tuple[Path, Path | None]] = []

    def spy_get_status(repo_path: str | Path, cache_dir: str | Path | None = None) -> Any:
        calls.append(
            (Path(repo_path).resolve(), Path(cache_dir) if cache_dir is not None else None)
        )
        return real_get_status(repo_path, cache_dir=cache_dir)

    monkeypatch.setattr(toolchain_mod, "get_toolchain_status", spy_get_status)
    if hasattr(doctor_mod, "get_toolchain_status"):
        monkeypatch.setattr(doctor_mod, "get_toolchain_status", spy_get_status)

    report = doctor_mod.run_doctor(repo, cache_dir=cache_dir)

    assert len(calls) >= 1, "run_doctor must delegate to get_toolchain_status"
    assert calls[0][0] == repo.resolve()
    assert calls[0][1] == cache_dir
    assert "typescript" in report["detected_languages"]
    assert report["runtimes"]["node"]["available"] is False
    assert report["tools"]["scip-typescript"]["installed"] is False


def test_doctor_cli_json_deterministic_missing_binaries_and_node_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "ts-app"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "ts-app", "dependencies": {"express": "^4.19.0"}}) + "\n",
        encoding="utf-8",
    )
    (repo / "src" / "server.ts").write_text("export const port = 3000;\n", encoding="utf-8")

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    rc = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK

    payload = json.loads(out)
    assert "typescript" in payload["detected_languages"]
    assert payload["runtimes"]["node"]["available"] is False
    assert payload["tools"]["scip-typescript"]["installed"] is False

    nm_dep = _find_dep(payload["dependencies"], language="typescript", name_substr="node_modules")
    assert nm_dep["ready"] is False
    assert isinstance(nm_dep.get("message"), str) and nm_dep["message"].strip()
    nm_fix = _assert_one_line_cmd(nm_dep.get("fix"))
    assert any(tok in nm_fix.lower() for tok in ("npm", "pnpm", "yarn", "install"))

    fix_commands = payload["fix_commands"]
    assert isinstance(fix_commands, list) and len(fix_commands) >= 1
    for cmd in fix_commands:
        _assert_one_line_cmd(cmd)
    assert any(nm_fix in cmd for cmd in fix_commands)

    # Anti-gaming: creating node_modules flips readiness to True without changing anything else.
    (repo / "node_modules" / "express").mkdir(parents=True)
    (repo / "node_modules" / "express" / "package.json").write_text(
        '{"name": "express", "version": "4.19.0"}\n', encoding="utf-8"
    )

    rc_after = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out_after = capsys.readouterr().out
    assert rc_after == EXIT_OK

    payload_after = json.loads(out_after)
    nm_dep_after = _find_dep(
        payload_after["dependencies"], language="typescript", name_substr="node_modules"
    )
    assert nm_dep_after["ready"] is True
    assert not nm_dep_after.get("fix")


def test_doctor_cli_text_reports_missing_tools_and_fix_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "ts-text"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "ts-text"}\n', encoding="utf-8")
    (repo / "src" / "app.ts").write_text("export const ok = true;\n", encoding="utf-8")

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    rc = main(["doctor", str(repo), "--cache-dir", str(cache_dir)])
    out = capsys.readouterr().out
    assert rc == EXIT_OK
    lower = out.lower()
    assert "typescript" in lower
    assert "scip-typescript" in lower
    assert "node_modules" in lower
    assert "install" in lower or "toolchain ensure" in lower

    tier1_section = out.split("Tier 1 Indexer Tools:", 1)[1].split("\n\n", 1)[0]
    assert "scip-typescript" in tier1_section
    assert "opengrep" not in tier1_section
    assert "joern" not in tier1_section
    assert "Optional Dataflow Engines:" in out
    optional_section = out.split("Optional Dataflow Engines:", 1)[1].split("\n\n", 1)[0]
    assert "opengrep" in optional_section and "NOT INSTALLED" in optional_section
    assert "joern" in optional_section and "NOT INSTALLED" in optional_section


def test_doctor_checks_python_venv_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "py-app"
    (repo / "src").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "py-app"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "src" / "main.py").write_text(
        "def hello() -> str:\n    return 'hi'\n", encoding="utf-8"
    )

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    rc = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK
    payload = json.loads(out)
    assert "python" in payload["detected_languages"]
    assert payload["tools"]["scip-python"]["installed"] is False

    venv_dep = _find_dep(payload["dependencies"], language="python", name_substr="venv")
    assert venv_dep["ready"] is False
    venv_fix = _assert_one_line_cmd(venv_dep.get("fix"))
    assert any(tok in venv_fix.lower() for tok in ("venv", "uv", "pip", "python"))

    # Anti-gaming: creating a local .venv flips Python venv readiness to True.
    (repo / ".venv" / "bin").mkdir(parents=True)
    (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    _make_executable(repo / ".venv" / "bin" / "python", "#!/bin/sh\nexit 0\n")

    rc_after = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out_after = capsys.readouterr().out
    assert rc_after == EXIT_OK
    payload_after = json.loads(out_after)
    venv_dep_after = _find_dep(payload_after["dependencies"], language="python", name_substr="venv")
    assert venv_dep_after["ready"] is True
    assert not venv_dep_after.get("fix")


def test_doctor_checks_go_mod_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "go-app"
    repo.mkdir()
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    rc = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK
    payload = json.loads(out)
    assert "go" in payload["detected_languages"]
    assert payload["runtimes"]["go"]["available"] is False
    assert payload["tools"]["scip-go"]["installed"] is False

    go_dep = _find_dep(payload["dependencies"], language="go", name_substr="go.mod")
    assert go_dep["ready"] is False
    go_fix = _assert_one_line_cmd(go_dep.get("fix"))
    assert "go" in go_fix.lower()

    # Anti-gaming: adding go.mod flips go.mod readiness to True.
    (repo / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")

    rc_after = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out_after = capsys.readouterr().out
    assert rc_after == EXIT_OK
    payload_after = json.loads(out_after)
    go_dep_after = _find_dep(payload_after["dependencies"], language="go", name_substr="go.mod")
    assert go_dep_after["ready"] is True
    assert not go_dep_after.get("fix")


def test_doctor_checks_maven_and_gradle_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Maven repo with empty PATH, empty cache_dir, and empty HOME (no mvn, no ./mvnw, no .m2)
    maven_repo = tmp_path / "maven-app"
    (maven_repo / "src" / "main" / "java").mkdir(parents=True)
    (maven_repo / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion></project>\n", encoding="utf-8"
    )
    (maven_repo / "src" / "main" / "java" / "App.java").write_text(
        "public class App {}\n", encoding="utf-8"
    )

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    rc_mvn = main(["doctor", str(maven_repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out_mvn = capsys.readouterr().out
    assert rc_mvn == EXIT_OK
    payload_mvn = json.loads(out_mvn)
    assert "java" in payload_mvn["detected_languages"]
    assert payload_mvn["runtimes"]["java"]["available"] is False
    assert payload_mvn["runtimes"]["mvn"]["available"] is False
    assert payload_mvn["tools"]["scip-java"]["installed"] is False

    mvn_dep = _find_dep(payload_mvn["dependencies"], language="java", name_substr="maven")
    assert mvn_dep["ready"] is False
    mvn_fix = _assert_one_line_cmd(mvn_dep.get("fix"))
    assert any(tok in mvn_fix.lower() for tok in ("mvn", "maven", "toolchain", "prime"))

    # Gradle repo with empty PATH, empty cache_dir, and empty HOME (no gradle/gradlew/.gradle)
    gradle_repo = tmp_path / "gradle-app"
    (gradle_repo / "src" / "main" / "java").mkdir(parents=True)
    (gradle_repo / "build.gradle").write_text("plugins { id 'java' }\n", encoding="utf-8")
    (gradle_repo / "src" / "main" / "java" / "App.java").write_text(
        "public class App {}\n", encoding="utf-8"
    )

    rc_grd = main(["doctor", str(gradle_repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out_grd = capsys.readouterr().out
    assert rc_grd == EXIT_OK
    payload_grd = json.loads(out_grd)
    assert "java" in payload_grd["detected_languages"]
    assert payload_grd["runtimes"]["gradle"]["available"] is False

    grd_dep = _find_dep(payload_grd["dependencies"], language="java", name_substr="gradle")
    assert grd_dep["ready"] is False
    grd_fix = _assert_one_line_cmd(grd_dep.get("fix"))
    assert any(tok in grd_fix.lower() for tok in ("gradle", "gradlew", "toolchain", "prime"))


def test_doctor_arch_indexer_fix_commands_parse_with_cli_and_quote_spaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "my java repo"
    (repo / "src" / "main" / "java").mkdir(parents=True)
    (repo / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion></project>\n", encoding="utf-8"
    )
    (repo / "build.gradle").write_text("plugins { id 'java' }\n", encoding="utf-8")
    (repo / "src" / "main" / "java" / "App.java").write_text(
        "public class App {}\n", encoding="utf-8"
    )

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    rc = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK

    payload = json.loads(out)
    arch_cmds = [c for c in payload["fix_commands"] if c.startswith("arch-indexer ")]
    assert len(arch_cmds) >= 2

    parser = build_parser()
    for cmd in arch_cmds:
        tokens = shlex.split(cmd)
        assert tokens[0] == "arch-indexer"
        parsed = parser.parse_args(tokens[1:])
        assert Path(parsed.repo) == repo.resolve()


def test_doctor_controlled_path_detects_present_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    _make_executable(bin_dir / "node", "#!/bin/sh\necho v20.11.0\n")

    repo = tmp_path / "ts-with-node"
    (repo / "src").mkdir(parents=True)
    (repo / "node_modules").mkdir()
    (repo / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (repo / "src" / "index.ts").write_text("export const n = 42;\n", encoding="utf-8")

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path, bin_dir=bin_dir)

    rc = main(["doctor", str(repo), "--cache-dir", str(cache_dir), "--format", "json"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK
    payload = json.loads(out)
    assert payload["runtimes"]["node"]["available"] is True
    assert payload["runtimes"]["node"]["version"] == "v20.11.0"
    assert payload["tools"]["scip-typescript"]["installed"] is False


# ---------------------------------------------------------------------------
# init --index online default + opt-in --offline
# ---------------------------------------------------------------------------


def test_init_index_defaults_to_online_and_calls_ensure_toolchain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import arch_indexer.cli as cli_mod

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"

    events: list[tuple[str, dict[str, Any]]] = []

    def fake_ensure(repo_path: str | Path, **kwargs: Any) -> dict[str, Any]:
        events.append(("ensure_toolchain", {"repo": str(repo_path), **kwargs}))
        return {
            "active_languages": ["python", "infra"],
            "installed": [],
            "skipped": [],
            "warnings": [],
            "runtimes": [],
            "cache_dir": str(cache_dir),
        }

    def fake_run_index(repo_path: str | Path, **kwargs: Any) -> int:
        events.append(("run_index", {"repo": str(repo_path), **kwargs}))
        return EXIT_OK

    monkeypatch.setattr(cli_mod, "ensure_toolchain", fake_ensure)
    monkeypatch.setattr(cli_mod, "run_index", fake_run_index)

    rc = main(["init", str(repo), "--index", "--cache-dir", str(cache_dir)])
    capsys.readouterr()

    assert rc == EXIT_OK
    assert (repo / ".mcp.json").is_file()
    assert [name for name, _ in events] == ["ensure_toolchain", "run_index"]
    assert events[0][1]["cache_dir"] == str(cache_dir)
    assert events[1][1]["offline"] is False
    assert events[1][1]["cache_dir"] == str(cache_dir)


def test_init_index_ensure_toolchain_failure_warns_and_still_indexes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import arch_indexer.cli as cli_mod

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"

    index_calls: list[dict[str, Any]] = []

    def failing_ensure(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("simulated offline network failure")

    def fake_run_index(repo_path: str | Path, **kwargs: Any) -> int:
        index_calls.append({"repo": str(repo_path), **kwargs})
        return EXIT_OK

    monkeypatch.setattr(cli_mod, "ensure_toolchain", failing_ensure)
    monkeypatch.setattr(cli_mod, "run_index", fake_run_index)

    rc = main(["init", str(repo), "--index", "--cache-dir", str(cache_dir)])
    captured = capsys.readouterr()

    assert rc == EXIT_OK
    assert "warning" in captured.err.lower() or "toolchain" in captured.err.lower()
    assert len(index_calls) == 1
    assert index_calls[0]["offline"] is False


def test_init_index_offline_skips_ensure_toolchain_and_passes_offline_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import arch_indexer.cli as cli_mod

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"

    def forbidden_ensure(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("ensure_toolchain must NOT be called when --offline is passed")

    index_calls: list[dict[str, Any]] = []

    def fake_run_index(repo_path: str | Path, **kwargs: Any) -> int:
        index_calls.append({"repo": str(repo_path), **kwargs})
        return EXIT_OK

    monkeypatch.setattr(cli_mod, "ensure_toolchain", forbidden_ensure)
    monkeypatch.setattr(cli_mod, "run_index", fake_run_index)

    rc = main(["init", str(repo), "--index", "--offline", "--cache-dir", str(cache_dir)])
    capsys.readouterr()

    assert rc == EXIT_OK
    assert len(index_calls) == 1
    assert index_calls[0]["offline"] is True
    assert index_calls[0]["cache_dir"] == str(cache_dir)


def test_init_index_offline_end_to_end_makes_zero_network_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "py-offline-repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}'\n",
        encoding="utf-8",
    )

    cache_dir, _ = _pin_clean_env(monkeypatch, tmp_path)

    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"Unexpected network call in --offline mode: {args!r} {kwargs!r}")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)

    rc = main(["init", str(repo), "--index", "--offline", "--cache-dir", str(cache_dir)])
    capsys.readouterr()

    assert rc == EXIT_OK
    assert (repo / ".mcp.json").is_file()
    assert (repo / "docs" / "graph.json").is_file()
    # Cache directory should contain the generated index.db without any downloaded tools.
    assert any(p.name == "index.db" for p in cache_dir.rglob("index.db"))
    assert not (cache_dir / "tools" / "node").exists()


def test_init_index_dry_run_skips_ensure_toolchain_and_indexing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import arch_indexer.cli as cli_mod

    repo = tmp_path / "dry-repo"
    repo.mkdir()

    def _forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("dry-run must not invoke ensure_toolchain or run_index")

    monkeypatch.setattr(cli_mod, "ensure_toolchain", _forbidden)
    monkeypatch.setattr(cli_mod, "run_index", _forbidden)

    rc = main(["init", str(repo), "--index", "--dry-run"])
    capsys.readouterr()

    assert rc == EXIT_OK
    assert list(repo.iterdir()) == []


def test_init_help_documents_offline_flag_and_online_default() -> None:
    parser = build_parser()
    # Extract the init subparser help text directly without calling sys.exit.
    init_subparser = None
    for action in parser._actions:
        if (
            hasattr(action, "choices")
            and isinstance(action.choices, dict)
            and "init" in action.choices
        ):
            init_subparser = action.choices["init"]
            break
    assert init_subparser is not None
    option_strings = {
        opt for action in init_subparser._actions for opt in getattr(action, "option_strings", ())
    }
    assert "--offline" in option_strings
    help_text = init_subparser.format_help()
    assert "--offline" in help_text
    assert "index --offline" not in help_text
    assert os.linesep in help_text
