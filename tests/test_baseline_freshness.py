"""Sanity checks for committed benchmark baseline artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("track", ["core", "rust"])
def test_committed_baseline_is_valid_and_passing(track: str) -> None:
    """Committed baselines for core and rust parse as schema 2.1 with zero FAIL repos."""
    baseline_path = REPO_ROOT / "benchmarks" / "baselines" / f"{track}.json"
    assert baseline_path.is_file(), f"Missing baseline file: {baseline_path}"

    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert payload.get("schema_version") == "2.1"

    repos = payload.get("repos")
    assert isinstance(repos, dict) and repos, f"{track}.json has no repos"

    failed = [slug for slug, entry in repos.items() if entry.get("status") != "PASS"]
    assert not failed, f"{track}.json has non-PASS repos: {failed}"

    summary = payload.get("summary", {})
    assert summary.get("failed", 0) == 0
    assert summary.get("passed") == len(repos)
