"""Sanity checks for committed benchmark baseline artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.bench.compare import compare_runs
from arch_indexer.bench.fetch import load_corpus

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_PATH = REPO_ROOT / "benchmarks" / "corpus.toml"


@pytest.mark.parametrize("track", ["core", "core_v2", "rust", "csharp"])
def test_committed_baseline_is_valid_and_passing(track: str) -> None:
    """Committed baselines match corpus.toml, have valid summaries, and pass compare_runs."""
    baseline_path = REPO_ROOT / "benchmarks" / "baselines" / f"{track}.json"
    assert baseline_path.is_file(), f"Missing baseline file: {baseline_path}"

    entries = load_corpus(CORPUS_PATH, track=track)
    assert entries, f"No corpus entries found for track {track!r}"
    expected_slugs = {entry.slug for entry in entries}

    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert payload.get("schema_version") == "2.1"

    repos = payload.get("repos")
    assert isinstance(repos, dict), f"{track}.json repos must be a mapping"
    assert set(repos) == expected_slugs

    failed = [slug for slug, entry in repos.items() if entry.get("status") != "PASS"]
    assert not failed, f"{track}.json has non-PASS repos: {failed}"

    assert payload.get("summary") == {
        "total": len(entries),
        "passed": len(entries),
        "failed": 0,
    }

    passed, report = compare_runs(payload, payload)
    assert passed is True, report
