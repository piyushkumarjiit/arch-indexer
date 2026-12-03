"""Lightweight git HEAD and graph.json I/O helpers."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any


def git_head(repo_path: str | Path) -> str | None:
    """Return the repository HEAD commit, or None when it is not a git checkout."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        head = proc.stdout.strip()
        return head if proc.returncode == 0 and head else None
    except OSError:
        return None


def load_graph(path: str | Path) -> dict[str, Any]:
    """Load a graph.json payload."""
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else {}
