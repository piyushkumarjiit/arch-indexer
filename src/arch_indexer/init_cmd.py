# SPDX-License-Identifier: FSL-1.1-ALv2
"""Configure local MCP and agent instruction files for ``arch-indexer init``."""

from __future__ import annotations

import json
import os
import re
import shlex
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.config import DEFAULT_DOCS_DIR

SUPPORTED_TOOLS: tuple[str, ...] = ("claude", "cursor", "vscode", "codex")
SERVER_NAME = "arch-indexer"
MARKER_START = "<!-- arch-indexer:start -->"
MARKER_END = "<!-- arch-indexer:end -->"

_CODEX_SECTION_RE = re.compile(
    r"^(?P<indent>[ \t]*)\[mcp_servers\."
    r"(?:arch-indexer|\"arch-indexer\"|'arch-indexer')\][ \t]*(?:#.*)?$"
)
_TOML_HEADER_RE = re.compile(r"^[ \t]*\[")


class InitError(Exception):
    """Raised when ``arch-indexer init`` encounters invalid config or arguments."""


@dataclass(frozen=True)
class PlannedFileChange:
    """Represents a single config or instruction file evaluated by ``init``."""

    path: Path
    status: str  # "create" | "update" | "unchanged"
    content: str
    kind: str  # "mcp" | "instructions"


@dataclass(frozen=True)
class InitResult:
    """Outcome of ``run_init``."""

    repo_root: Path
    tools: tuple[str, ...]
    changes: tuple[PlannedFileChange, ...]
    has_drift: bool
    wrote_files: bool


def parse_tools_arg(tools_raw: str | None, repo_root: Path) -> tuple[str, ...]:
    """Resolve explicit ``--tools`` CSV or auto-detect agent configs in ``repo_root``."""
    if tools_raw is not None:
        parts = [item.strip().lower() for item in tools_raw.split(",") if item.strip()]
        if not parts:
            raise InitError("--tools must name at least one tool (claude, cursor, vscode, codex)")
        unknown = [item for item in parts if item not in SUPPORTED_TOOLS]
        if unknown:
            raise InitError(
                f"Unknown tool(s): {', '.join(unknown)}. Supported: {', '.join(SUPPORTED_TOOLS)}"
            )
        return tuple(dict.fromkeys(parts))

    detected: list[str] = []
    if (repo_root / ".mcp.json").exists() or (repo_root / ".claude").is_dir():
        detected.append("claude")
    if (repo_root / ".cursor" / "mcp.json").exists() or (repo_root / ".cursor").is_dir():
        detected.append("cursor")
    if (repo_root / ".vscode" / "mcp.json").exists() or (repo_root / ".vscode").is_dir():
        detected.append("vscode")
    if (repo_root / ".codex" / "config.toml").exists() or (repo_root / ".codex").is_dir():
        detected.append("codex")
    return tuple(detected) if detected else ("claude",)


def build_mcp_server_spec(
    *,
    command: str = "arch-indexer",
    docs_dir: str = DEFAULT_DOCS_DIR,
    cache_dir: str | None = None,
) -> tuple[str, list[str]]:
    """Return ``(executable, args)`` for the ``arch-indexer mcp`` server entry."""
    try:
        cmd_parts = shlex.split(command)
    except ValueError as exc:
        raise InitError(f"Invalid --command value {command!r}: {exc}") from exc
    if not cmd_parts:
        raise InitError("--command must not be empty")

    executable = cmd_parts[0]
    args: list[str] = [*cmd_parts[1:], "mcp", "--repo", "."]
    if docs_dir and docs_dir != DEFAULT_DOCS_DIR:
        args.extend(["--docs-dir", docs_dir])
    if cache_dir is not None and cache_dir != "":
        args.extend(["--cache-dir", cache_dir])
    return executable, args


def _plan_json_mcp_file(
    path: Path,
    *,
    container_key: str,
    entry: dict[str, Any],
) -> PlannedFileChange:
    if path.exists():
        if not path.is_file():
            raise InitError(f"Expected file at {path}, found non-file")
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise InitError(f"Failed to read {path}: {exc}") from exc
        if raw.strip():
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise InitError(f"Malformed JSON in {path}: {exc}") from exc
            if not isinstance(data, dict):
                raise InitError(f"Expected JSON object at root of {path}")
        else:
            data = {}

        servers = data.get(container_key)
        if servers is None:
            servers = {}
        elif not isinstance(servers, dict):
            raise InitError(f"Expected JSON object for '{container_key}' in {path}")

        if servers.get(SERVER_NAME) == entry:
            return PlannedFileChange(path=path, status="unchanged", content=raw, kind="mcp")

        updated_servers = dict(servers)
        updated_servers[SERVER_NAME] = entry
        updated_data = dict(data)
        updated_data[container_key] = updated_servers
        rendered = json.dumps(updated_data, indent=2) + "\n"
        return PlannedFileChange(path=path, status="update", content=rendered, kind="mcp")

    rendered = json.dumps({container_key: {SERVER_NAME: entry}}, indent=2) + "\n"
    return PlannedFileChange(path=path, status="create", content=rendered, kind="mcp")


def _render_codex_section(executable: str, args: list[str]) -> str:
    args_toml = ", ".join(json.dumps(item) for item in args)
    return (
        f"[mcp_servers.{SERVER_NAME}]\ncommand = {json.dumps(executable)}\nargs = [{args_toml}]\n"
    )


def _plan_codex_toml_file(
    path: Path,
    *,
    executable: str,
    args: list[str],
) -> PlannedFileChange:
    expected_entry: dict[str, Any] = {"command": executable, "args": list(args)}
    section_text = _render_codex_section(executable, args)

    if not path.exists():
        return PlannedFileChange(path=path, status="create", content=section_text, kind="mcp")
    if not path.is_file():
        raise InitError(f"Expected file at {path}, found non-file")

    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InitError(f"Failed to read {path}: {exc}") from exc

    try:
        parsed = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise InitError(f"Malformed TOML in {path}: {exc}") from exc

    mcp_servers = parsed.get("mcp_servers")
    if mcp_servers is not None and not isinstance(mcp_servers, dict):
        raise InitError(f"Expected TOML table for 'mcp_servers' in {path}")

    existing_entry = mcp_servers.get(SERVER_NAME) if isinstance(mcp_servers, dict) else None
    if existing_entry == expected_entry:
        return PlannedFileChange(path=path, status="unchanged", content=raw, kind="mcp")

    lines = raw.splitlines(keepends=True)
    header_idx: int | None = None
    for idx, line in enumerate(lines):
        if _CODEX_SECTION_RE.match(line.rstrip("\r\n")):
            header_idx = idx
            break

    if header_idx is not None:
        end_idx = len(lines)
        for idx in range(header_idx + 1, len(lines)):
            if _TOML_HEADER_RE.match(lines[idx]):
                end_idx = idx
                break
        trailing_blank = "\n" if end_idx < len(lines) else ""
        new_raw = (
            "".join(lines[:header_idx]) + section_text + trailing_blank + "".join(lines[end_idx:])
        )
    else:
        if existing_entry is not None:
            raise InitError(
                f"Cannot surgically update non-table 'mcp_servers.{SERVER_NAME}' in {path}"
            )
        if not raw:
            new_raw = section_text
        elif raw.endswith("\n\n"):
            new_raw = raw + section_text
        elif raw.endswith("\n"):
            new_raw = raw + "\n" + section_text
        else:
            new_raw = raw + "\n\n" + section_text

    if new_raw == raw:
        return PlannedFileChange(path=path, status="unchanged", content=raw, kind="mcp")

    try:
        tomllib.loads(new_raw)
    except tomllib.TOMLDecodeError as exc:
        raise InitError(f"Updated TOML for {path} is invalid: {exc}") from exc

    return PlannedFileChange(path=path, status="update", content=new_raw, kind="mcp")


def render_instructions_block() -> str:
    """Render the concise (< 25 lines) managed agent instructions snippet."""
    return "\n".join(
        [
            MARKER_START,
            "## arch-indexer (Architecture Truth Engine)",
            "",
            "Use `arch_map` (MCP) or `arch-indexer query` instead of `docs/graph.json`:",
            "- Architecture overview: `arch_map` (MCP) / `arch-indexer query arch-map`",
            "- Symbol lookup & callers: `def`, `refs`, `reach`, `blast_radius`, `flow_trace`",
            "- Entrypoints & coverage: `entrypoints`, `file_symbols`, `module_summary`, `units`",
            "- Do not read `docs/graph.json` or `docs/arch/**` directly.",
            "- Do not run `arch-indexer index` unless asked.",
            MARKER_END,
        ]
    )


def _plan_instructions_file(path: Path) -> PlannedFileChange:
    block = render_instructions_block()
    if not path.exists():
        return PlannedFileChange(
            path=path, status="create", content=block + "\n", kind="instructions"
        )
    if not path.is_file():
        raise InitError(f"Expected file at {path}, found non-file")

    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InitError(f"Failed to read {path}: {exc}") from exc

    start_idx = raw.find(MARKER_START)
    end_idx = raw.find(MARKER_END)

    if (start_idx == -1) != (end_idx == -1):
        raise InitError(f"Incomplete arch-indexer marker block in {path}")
    if start_idx != -1 and end_idx < start_idx:
        raise InitError(f"Reversed arch-indexer marker block in {path}")

    if start_idx != -1:
        end_after = end_idx + len(MARKER_END)
        if raw[start_idx:end_after] == block:
            return PlannedFileChange(
                path=path, status="unchanged", content=raw, kind="instructions"
            )
        new_raw = raw[:start_idx] + block + raw[end_after:]
        return PlannedFileChange(path=path, status="update", content=new_raw, kind="instructions")

    if not raw:
        new_raw = block + "\n"
    elif raw.endswith("\n\n"):
        new_raw = raw + block + "\n"
    elif raw.endswith("\n"):
        new_raw = raw + "\n" + block + "\n"
    else:
        new_raw = raw + "\n\n" + block + "\n"

    return PlannedFileChange(path=path, status="update", content=new_raw, kind="instructions")


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def plan_init(
    repo: str | Path = ".",
    *,
    tools: str | None = None,
    command: str = "arch-indexer",
    docs_dir: str = DEFAULT_DOCS_DIR,
    cache_dir: str | None = None,
    agents_md: bool = False,
    claude_md: bool = False,
) -> tuple[Path, tuple[str, ...], list[PlannedFileChange]]:
    """Compute all file operations for ``arch-indexer init`` without mutating disk."""
    repo_root = Path(repo).resolve()
    if not repo_root.is_dir():
        raise InitError(f"Repository path is not a directory: {repo}")

    selected_tools = parse_tools_arg(tools, repo_root)
    executable, args = build_mcp_server_spec(
        command=command,
        docs_dir=docs_dir,
        cache_dir=cache_dir,
    )

    changes: list[PlannedFileChange] = []
    for tool in selected_tools:
        if tool == "claude":
            changes.append(
                _plan_json_mcp_file(
                    repo_root / ".mcp.json",
                    container_key="mcpServers",
                    entry={"command": executable, "args": list(args)},
                )
            )
        elif tool == "cursor":
            changes.append(
                _plan_json_mcp_file(
                    repo_root / ".cursor" / "mcp.json",
                    container_key="mcpServers",
                    entry={"command": executable, "args": list(args)},
                )
            )
        elif tool == "vscode":
            changes.append(
                _plan_json_mcp_file(
                    repo_root / ".vscode" / "mcp.json",
                    container_key="servers",
                    entry={"type": "stdio", "command": executable, "args": list(args)},
                )
            )
        elif tool == "codex":
            changes.append(
                _plan_codex_toml_file(
                    repo_root / ".codex" / "config.toml",
                    executable=executable,
                    args=args,
                )
            )

    if agents_md:
        changes.append(_plan_instructions_file(repo_root / "AGENTS.md"))
    if claude_md:
        changes.append(_plan_instructions_file(repo_root / "CLAUDE.md"))

    return repo_root, selected_tools, changes


def run_init(
    repo: str | Path = ".",
    *,
    tools: str | None = None,
    command: str = "arch-indexer",
    docs_dir: str = DEFAULT_DOCS_DIR,
    cache_dir: str | None = None,
    agents_md: bool = False,
    claude_md: bool = False,
    dry_run: bool = False,
    check: bool = False,
) -> InitResult:
    """Plan and optionally apply ``arch-indexer init`` changes atomically."""
    repo_root, selected_tools, changes = plan_init(
        repo,
        tools=tools,
        command=command,
        docs_dir=docs_dir,
        cache_dir=cache_dir,
        agents_md=agents_md,
        claude_md=claude_md,
    )
    has_drift = any(change.status != "unchanged" for change in changes)
    wrote_files = False
    if not dry_run and not check:
        for change in changes:
            if change.status != "unchanged":
                _atomic_write_text(change.path, change.content)
                wrote_files = True

    return InitResult(
        repo_root=repo_root,
        tools=selected_tools,
        changes=tuple(changes),
        has_drift=has_drift,
        wrote_files=wrote_files,
    )


def format_init_summary(
    result: InitResult,
    *,
    dry_run: bool = False,
    check: bool = False,
) -> str:
    """Format a concise human-readable summary of ``run_init`` results."""
    mode = "check" if check else ("dry-run" if dry_run else "apply")
    lines = [
        f"arch-indexer init ({mode}) for {result.repo_root} [tools: {', '.join(result.tools)}]"
    ]
    for change in result.changes:
        try:
            rel = change.path.relative_to(result.repo_root)
        except ValueError:
            rel = change.path
        lines.append(f"  {change.status:9s} {rel}")
    return "\n".join(lines) + "\n"
