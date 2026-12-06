# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for global --config <path> CLI override and ARCH_INDEXER_CONFIG."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from arch_indexer.cli import (
    EXIT_DELTA_DETECTED,
    EXIT_ERROR,
    EXIT_OK,
    _preprocess_query_argv,
    build_parser,
    main,
)
from arch_indexer.core.config import config_override, get_repo_cache_id, resolve_repo_config_path
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _make_python_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "db").mkdir(parents=True)
    (repo / "src" / "api" / "orders.py").write_text(
        "from src.db.store import save_order\n\ndef handle_order(x):\n    return save_order(x)\n",
        encoding="utf-8",
    )
    (repo / "src" / "db" / "store.py").write_text(
        "import urllib.request\n\n"
        "def save_order(x):\n"
        '    return urllib.request.urlopen("http://redis-cache/set")\n',
        encoding="utf-8",
    )
    (repo / "src" / "db" / "dsn.py").write_text(
        "import urllib.request\n\n"
        "def fetch_dsn():\n"
        '    return urllib.request.urlopen("https://dsn.example.com")\n',
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        "services:\n  redis-cache:\n    image: redis:7-alpine\n",
        encoding="utf-8",
    )
    return repo


def test_resolve_repo_config_path_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    explicit = tmp_path / "explicit.toml"
    override = tmp_path / "override.toml"
    env_cfg = tmp_path / "env.toml"

    monkeypatch.delenv("ARCH_INDEXER_CONFIG", raising=False)
    assert resolve_repo_config_path(repo) == repo / ".arch-indexer.toml"

    monkeypatch.setenv("ARCH_INDEXER_CONFIG", str(env_cfg))
    assert resolve_repo_config_path(repo) == env_cfg.resolve()

    with config_override(override):
        assert resolve_repo_config_path(repo) == override.resolve()
        assert resolve_repo_config_path(repo, config_path=explicit) == explicit.resolve()

    assert resolve_repo_config_path(repo) == env_cfg.resolve()


@pytest.mark.parametrize("flag_position", ["global", "subcommand", "env"])
def test_cli_index_and_check_arch_apply_external_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flag_position: str,
) -> None:
    repo = _make_python_repo(tmp_path)
    docs_dir = tmp_path / "docs"
    cache_dir = tmp_path / "cache"
    ext_cfg = tmp_path / "external.toml"
    ext_cfg.write_text(
        '[modules.map]\n"src/api" = "api"\n"src/db" = "db"\n\n'
        '[sidecars.redis]\nservice = "redis-cache"\nfiles = ["src/db/store.py"]\n\n'
        '[external_sinks.dsn]\ntarget = "ext:cfg:DSN"\nlabel = "Order DSN"\n'
        'files = ["src/db/dsn.py"]\n\n'
        '[arch.rules]\nforbid = ["mod:api -> mod:db"]\n',
        encoding="utf-8",
    )

    if flag_position == "global":
        index_argv = [
            "--config",
            str(ext_cfg),
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
        ]
        arch_argv = [
            "--config",
            str(ext_cfg),
            "check-arch",
            str(repo),
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
            "--format",
            "json",
        ]
    elif flag_position == "subcommand":
        index_argv = [
            "index",
            str(repo),
            "--config",
            str(ext_cfg),
            "--offline",
            "--force-full",
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
        ]
        arch_argv = [
            "check-arch",
            str(repo),
            "--config",
            str(ext_cfg),
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
            "--format",
            "json",
        ]
    else:
        monkeypatch.setenv("ARCH_INDEXER_CONFIG", str(ext_cfg))
        index_argv = [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
        ]
        arch_argv = [
            "check-arch",
            str(repo),
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
            "--format",
            "json",
        ]

    assert main(index_argv) in (EXIT_OK, EXIT_DELTA_DETECTED)
    assert not (repo / ".arch-indexer.toml").exists()

    graph = json.loads((docs_dir / "graph.json").read_text(encoding="utf-8"))
    assert any(sc.get("id") == "svc:redis-cache" for sc in graph.get("sidecars", []))
    assert any(e.get("target") == "ext:cfg:DSN" for e in graph.get("edges", []))

    capsys.readouterr()
    rc = main(arch_argv)
    assert rc in (EXIT_OK, 3)
    payload = json.loads(capsys.readouterr().out)
    assert payload.get("summary", {}).get("forbid_rules_checked", 0) >= 1


def test_cli_missing_or_dir_config_exits_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does-not-exist.toml"
    assert main(["--config", str(missing), "index", str(tmp_path)]) == EXIT_ERROR
    err_missing = capsys.readouterr().err
    assert "not found" in err_missing.lower() or "config" in err_missing.lower()

    assert main(["index", str(tmp_path), "--config", str(tmp_path)]) == EXIT_ERROR
    err_dir = capsys.readouterr().err
    assert "not a file" in err_dir.lower() or "config" in err_dir.lower()


def test_mcp_architecture_violations_cache_invalidates_on_external_config(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    docs_dir = repo / "docs"
    docs_dir.mkdir()
    cache_dir = tmp_path / "cache"
    ext_cfg = tmp_path / "ext.toml"
    ext_cfg.write_text('[arch.rules]\nforbid = ["mod:api -> mod:db"]\n', encoding="utf-8")

    (docs_dir / "graph.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "nodes": [
                    {"id": "mod:api", "kind": "module", "label": "api"},
                    {"id": "mod:db", "kind": "module", "label": "db"},
                ],
                "edges": [{"source": "mod:api", "target": "mod:db", "kind": "imports"}],
            }
        ),
        encoding="utf-8",
    )
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    store.close()

    handlers = ReadOnlyMcpHandlers(repo, docs_dir=docs_dir, cache_dir=cache_dir)
    with config_override(ext_cfg):
        first = handlers.dispatch("architecture_violations", {})
        assert first["summary"]["rule_violations"] == 1

        ext_cfg.write_text("[arch.rules]\nforbid = []\n", encoding="utf-8")
        st = ext_cfg.stat()
        os.utime(ext_cfg, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))

        second = handlers.dispatch("architecture_violations", {})
        assert second["summary"]["rule_violations"] == 0


def test_cli_invalid_env_config_exits_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "does-not-exist.toml"
    monkeypatch.setenv("ARCH_INDEXER_CONFIG", str(missing))
    assert main(["index", str(tmp_path)]) == EXIT_ERROR
    assert "not found" in capsys.readouterr().err.lower()

    monkeypatch.setenv("ARCH_INDEXER_CONFIG", str(tmp_path))
    assert main(["index", str(tmp_path)]) == EXIT_ERROR
    assert "not a file" in capsys.readouterr().err.lower()


def test_cli_flag_overrides_invalid_env_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_python_repo(tmp_path)
    docs_dir = tmp_path / "docs"
    cache_dir = tmp_path / "cache"
    ext_cfg = tmp_path / "external.toml"
    ext_cfg.write_text("", encoding="utf-8")

    monkeypatch.setenv("ARCH_INDEXER_CONFIG", str(tmp_path / "missing.toml"))
    rc = main(
        [
            "--config",
            str(ext_cfg),
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc in (EXIT_OK, EXIT_DELTA_DETECTED)


@pytest.mark.parametrize(
    ("argv", "expected_config"),
    [
        (["query", "--config", "ext.toml", "def", "MySym"], "ext.toml"),
        (["query", "--config=ext.toml", "def", "MySym"], "ext.toml"),
        (["--config", "a.toml", "--config", "b.toml", "query", "def", "MySym"], "b.toml"),
        (["--config=a.toml", "query", "--config=b.toml", "def", "MySym"], "b.toml"),
    ],
)
def test_query_preprocess_handles_config_positions(
    argv: list[str],
    expected_config: str,
) -> None:
    parser = build_parser()
    preprocessed = _preprocess_query_argv(argv, getattr(parser, "query_actions", frozenset()))
    args = parser.parse_args(preprocessed)
    assert args.command == "query"
    assert args.repo == "."
    assert args.query_action == "def"
    assert args.symbol == "MySym"
    assert args.config == expected_config
