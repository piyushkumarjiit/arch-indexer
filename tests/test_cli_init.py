# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import json
import tomllib
from pathlib import Path

from arch_indexer.cli import EXIT_ERROR, EXIT_OK, EXIT_VALIDATION_FAILED, main
from arch_indexer.init_cmd import MARKER_END, MARKER_START


def test_init_auto_detects_existing_agent_dirs_and_preserves_other_servers(
    tmp_path: Path, capsys
) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "other-mcp": {"command": "npx", "args": ["-y", "other"]},
                },
                "customTopKey": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"cursor-sibling": {"command": "echo"}}}, indent=2) + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "mcp.json").write_text(
        json.dumps(
            {"servers": {"vscode-sibling": {"type": "stdio", "command": "node"}}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        '# Top-level comment\nmodel = "gpt-5"\n\n'
        '[mcp_servers.other]\ncommand = "other-cmd"\nargs = ["--flag"]\n',
        encoding="utf-8",
    )

    rc = main(["init", str(tmp_path)])
    capsys.readouterr()
    assert rc == EXIT_OK

    # C3: AGENTS.md and CLAUDE.md are NOT created by default.
    assert not (tmp_path / "AGENTS.md").exists()
    assert not (tmp_path / "CLAUDE.md").exists()

    claude_cfg = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert claude_cfg["customTopKey"] is True
    assert claude_cfg["mcpServers"]["other-mcp"] == {"command": "npx", "args": ["-y", "other"]}
    assert claude_cfg["mcpServers"]["arch-indexer"] == {
        "command": "arch-indexer",
        "args": ["mcp", "--repo", "."],
    }

    cursor_cfg = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_cfg["mcpServers"]["cursor-sibling"] == {"command": "echo"}
    assert cursor_cfg["mcpServers"]["arch-indexer"] == {
        "command": "arch-indexer",
        "args": ["mcp", "--repo", "."],
    }

    vscode_cfg = json.loads((tmp_path / ".vscode" / "mcp.json").read_text(encoding="utf-8"))
    assert vscode_cfg["servers"]["vscode-sibling"] == {"type": "stdio", "command": "node"}
    assert vscode_cfg["servers"]["arch-indexer"] == {
        "type": "stdio",
        "command": "arch-indexer",
        "args": ["mcp", "--repo", "."],
    }

    codex_raw = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert "# Top-level comment" in codex_raw
    codex_cfg = tomllib.loads(codex_raw)
    assert codex_cfg["model"] == "gpt-5"
    assert codex_cfg["mcp_servers"]["other"] == {"command": "other-cmd", "args": ["--flag"]}
    assert codex_cfg["mcp_servers"]["arch-indexer"] == {
        "command": "arch-indexer",
        "args": ["mcp", "--repo", "."],
    }


def test_init_is_idempotent_and_check_mode_exits_zero_or_three(tmp_path: Path, capsys) -> None:
    rc_before = main(
        [
            "init",
            str(tmp_path),
            "--tools",
            "claude,cursor,vscode,codex",
            "--agents-md",
            "--check",
        ]
    )
    capsys.readouterr()
    assert rc_before == EXIT_VALIDATION_FAILED
    assert not (tmp_path / ".mcp.json").exists()

    rc_first = main(
        [
            "init",
            str(tmp_path),
            "--tools",
            "claude,cursor,vscode,codex",
            "--agents-md",
        ]
    )
    capsys.readouterr()
    assert rc_first == EXIT_OK

    snapshot = {
        ".mcp.json": (tmp_path / ".mcp.json").read_text(encoding="utf-8"),
        ".cursor/mcp.json": (tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"),
        ".vscode/mcp.json": (tmp_path / ".vscode" / "mcp.json").read_text(encoding="utf-8"),
        ".codex/config.toml": (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8"),
        "AGENTS.md": (tmp_path / "AGENTS.md").read_text(encoding="utf-8"),
    }

    rc_second = main(
        [
            "init",
            str(tmp_path),
            "--tools",
            "claude,cursor,vscode,codex",
            "--agents-md",
        ]
    )
    capsys.readouterr()
    assert rc_second == EXIT_OK
    for rel, expected in snapshot.items():
        assert (tmp_path / rel).read_text(encoding="utf-8") == expected

    rc_check = main(
        [
            "init",
            str(tmp_path),
            "--tools",
            "claude,cursor,vscode,codex",
            "--agents-md",
            "--check",
        ]
    )
    capsys.readouterr()
    assert rc_check == EXIT_OK


def test_init_dry_run_writes_nothing(tmp_path: Path, capsys) -> None:
    rc = main(
        [
            "init",
            str(tmp_path),
            "--tools",
            "claude,cursor,vscode,codex",
            "--agents-md",
            "--claude-md",
            "--dry-run",
        ]
    )
    out = capsys.readouterr().out
    assert rc == EXIT_OK
    assert "dry-run" in out
    assert list(tmp_path.iterdir()) == []


def test_init_agents_md_marker_block_update_preserves_user_prose(tmp_path: Path, capsys) -> None:
    agents_md = tmp_path / "AGENTS.md"
    agents_md.write_text(
        "# Team Rules\n\n"
        "Always run tests.\n\n"
        f"{MARKER_START}\n"
        "stale content\n"
        f"{MARKER_END}\n\n"
        "## Footer\nKeep this untouched.\n",
        encoding="utf-8",
    )

    rc = main(["init", str(tmp_path), "--agents-md", "--claude-md"])
    capsys.readouterr()
    assert rc == EXIT_OK

    updated = agents_md.read_text(encoding="utf-8")
    assert updated.startswith("# Team Rules\n\nAlways run tests.\n\n")
    assert updated.endswith("\n\n## Footer\nKeep this untouched.\n")
    assert "stale content" not in updated
    assert "arch_map" in updated
    block_lines = updated[updated.index(MARKER_START) : updated.index(MARKER_END) + len(MARKER_END)]
    assert len(block_lines.splitlines()) < 25
    assert (tmp_path / "CLAUDE.md").is_file()


def test_init_malformed_json_exits_one_without_clobbering(tmp_path: Path, capsys) -> None:
    mcp_json = tmp_path / ".mcp.json"
    corrupt = "{not valid json\n"
    mcp_json.write_text(corrupt, encoding="utf-8")

    rc = main(["init", str(tmp_path), "--tools", "claude"])
    err = capsys.readouterr().err
    assert rc == EXIT_ERROR
    assert "Malformed JSON" in err
    assert mcp_json.read_text(encoding="utf-8") == corrupt


def test_init_malformed_toml_and_custom_options(tmp_path: Path, capsys) -> None:
    (tmp_path / ".codex").mkdir()
    codex_toml = tmp_path / ".codex" / "config.toml"
    corrupt_toml = "[mcp_servers\nbroken = [\n"
    codex_toml.write_text(corrupt_toml, encoding="utf-8")

    rc_bad = main(["init", str(tmp_path), "--tools", "codex"])
    err = capsys.readouterr().err
    assert rc_bad == EXIT_ERROR
    assert "Malformed TOML" in err
    assert codex_toml.read_text(encoding="utf-8") == corrupt_toml

    # Fallback to claude when no agent dirs exist + custom command/docs-dir/cache-dir
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    rc_ok = main(
        [
            "init",
            str(fresh),
            "--command",
            "uvx arch-indexer",
            "--docs-dir",
            "custom-docs",
            "--cache-dir",
            ".custom-cache",
        ]
    )
    capsys.readouterr()
    assert rc_ok == EXIT_OK
    cfg = json.loads((fresh / ".mcp.json").read_text(encoding="utf-8"))
    assert cfg["mcpServers"]["arch-indexer"] == {
        "command": "uvx",
        "args": [
            "arch-indexer",
            "mcp",
            "--repo",
            ".",
            "--docs-dir",
            "custom-docs",
            "--cache-dir",
            ".custom-cache",
        ],
    }


def test_init_codex_section_update_preserves_siblings(tmp_path: Path, capsys) -> None:
    (tmp_path / ".codex").mkdir()
    codex_toml = tmp_path / ".codex" / "config.toml"
    codex_toml.write_text(
        '[mcp_servers.arch-indexer]\ncommand = "old-cmd"\nargs = ["old"]\n\n'
        '[mcp_servers.other]\ncommand = "keep-me"\n',
        encoding="utf-8",
    )
    rc = main(["init", str(tmp_path), "--tools", "codex"])
    capsys.readouterr()
    assert rc == EXIT_OK

    parsed = tomllib.loads(codex_toml.read_text(encoding="utf-8"))
    assert parsed["mcp_servers"]["arch-indexer"] == {
        "command": "arch-indexer",
        "args": ["mcp", "--repo", "."],
    }
    assert parsed["mcp_servers"]["other"] == {"command": "keep-me"}


def test_init_codex_subtable_is_idempotent_and_check_passes(tmp_path: Path, capsys) -> None:
    (tmp_path / ".codex").mkdir()
    codex_toml = tmp_path / ".codex" / "config.toml"
    initial = (
        "[mcp_servers.arch-indexer]\n"
        'command = "old-cmd"\n'
        'args = ["old"]\n\n'
        "[mcp_servers.arch-indexer.env]\n"
        'ARCH_INDEXER_LOG = "info"\n'
    )
    codex_toml.write_text(initial, encoding="utf-8")

    rc_check_before = main(["init", str(tmp_path), "--tools", "codex", "--check"])
    capsys.readouterr()
    assert rc_check_before == EXIT_VALIDATION_FAILED

    rc_apply = main(["init", str(tmp_path), "--tools", "codex"])
    capsys.readouterr()
    assert rc_apply == EXIT_OK

    after_apply = codex_toml.read_text(encoding="utf-8")
    parsed = tomllib.loads(after_apply)
    assert parsed["mcp_servers"]["arch-indexer"] == {
        "command": "arch-indexer",
        "args": ["mcp", "--repo", "."],
        "env": {"ARCH_INDEXER_LOG": "info"},
    }

    rc_check_after = main(["init", str(tmp_path), "--tools", "codex", "--check"])
    out_check = capsys.readouterr().out
    assert rc_check_after == EXIT_OK
    assert "unchanged" in out_check

    rc_reapply = main(["init", str(tmp_path), "--tools", "codex"])
    out_reapply = capsys.readouterr().out
    assert rc_reapply == EXIT_OK
    assert "unchanged" in out_reapply
    assert codex_toml.read_text(encoding="utf-8") == after_apply
