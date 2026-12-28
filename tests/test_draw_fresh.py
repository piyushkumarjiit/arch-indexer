"""Unit tests for bench/draw_fresh.py."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.bench.draw_fresh import (
    candidate_hash,
    draw_fresh,
    is_template_or_example,
    load_exclusions,
    main,
)


def _fake_fetcher(repos: list[dict[str, Any]], commits: dict[str, str]):
    def _fetch(endpoint: str) -> Any:
        if endpoint.startswith("search/repositories"):
            return {"items": repos}
        if endpoint.startswith("repos/") and "/commits/" in endpoint:
            parts = endpoint.split("/")
            full_name = f"{parts[1]}/{parts[2]}"
            return {"sha": commits.get(full_name, "a" * 40)}
        raise AssertionError(f"unexpected endpoint: {endpoint}")

    return _fetch


def test_template_and_example_exclusions() -> None:
    assert is_template_or_example({"name": "hono-starter", "full_name": "a/hono-starter"})
    assert is_template_or_example({"name": "hono-examples", "full_name": "a/hono-examples"})
    assert is_template_or_example({"name": "app", "full_name": "a/app", "description": "Demo app"})
    assert is_template_or_example(
        {"name": "app", "full_name": "a/app", "topics": ["boilerplate", "templates"]}
    )
    assert is_template_or_example({"name": "app", "full_name": "a/app", "is_template": True})
    assert is_template_or_example({"name": "app", "full_name": "a/app", "archived": True})
    assert not is_template_or_example(
        {"name": "billing-api", "full_name": "acme/billing-api", "description": "REST service"}
    )


def test_draw_fresh_deterministic_hash_sort_and_exclusions(tmp_path: Path, capsys: Any) -> None:
    corpus = tmp_path / "corpus.toml"
    corpus.write_text('[[repos]]\nrepo = "acme/already-studied"\n', encoding="utf-8")
    exclude = tmp_path / "do-not-draw.txt"
    exclude.write_text("# sealed\nacme/secret-holdout\n", encoding="utf-8")

    repos = [
        {"full_name": "acme/already-studied", "name": "already-studied", "stargazers_count": 200},
        {"full_name": "acme/secret-holdout", "name": "secret-holdout", "stargazers_count": 300},
        {"full_name": "acme/hono-template", "name": "hono-template", "stargazers_count": 400},
        {
            "full_name": "acme/alpha",
            "name": "alpha",
            "stargazers_count": 150,
            "pushed_at": "2026-10-01",
        },
        {
            "full_name": "acme/beta",
            "name": "beta",
            "stargazers_count": 250,
            "pushed_at": "2026-11-01",
        },
        {
            "full_name": "acme/gamma",
            "name": "gamma",
            "stargazers_count": 350,
            "pushed_at": "2026-12-01",
        },
    ]
    commits = {
        "acme/alpha": "1" * 40,
        "acme/beta": "2" * 40,
        "acme/gamma": "3" * 40,
    }
    snapshot = tmp_path / "snap.json"
    res = draw_fresh(
        ecosystem="ts",
        dependency="hono",
        seed="seed-2026",
        limit=2,
        corpus_path=corpus,
        exclude_file=exclude,
        fetcher=_fake_fetcher(repos, commits),
        today="2026-12-27",
    )
    assert res["date"] == "2026-12-27"
    expected_order = sorted(
        ["acme/alpha", "acme/beta", "acme/gamma"],
        key=lambda n: hashlib.sha256(f"seed-2026:{n}".encode()).hexdigest(),
    )[:2]
    assert [c["full_name"] for c in res["candidates"]] == expected_order
    for c in res["candidates"]:
        assert c["commit_sha"] == commits[c["full_name"]]
        assert (
            c["hash"]
            == hashlib.sha256(f"seed-2026:{c['full_name']}".encode()).hexdigest()
        )
    assert candidate_hash("seed-2026", "acme/alpha") != candidate_hash("seed-2027", "acme/alpha")

    # CLI must never print excluded repo names or exclusion counts
    with _patch_fetch(repos, commits):
        rc = main(
            [
                "--ecosystem",
                "ts",
                "--dependency",
                "hono",
                "--seed",
                "seed-2026",
                "--limit",
                "2",
                "--corpus",
                str(corpus),
                "--exclude-file",
                str(exclude),
                "--snapshot",
                str(snapshot),
            ]
        )
    assert rc == 0
    out = capsys.readouterr().out
    assert "secret-holdout" not in out
    assert "already-studied" not in out
    assert "excluded" not in out.lower()
    saved = json.loads(snapshot.read_text(encoding="utf-8"))
    assert len(saved["candidates"]) == 2
    assert "acme/secret-holdout" not in json.dumps(saved)


def _patch_fetch(repos: list[dict[str, Any]], commits: dict[str, str]):
    from unittest.mock import patch

    return patch(
        "arch_indexer.bench.draw_fresh._gh_api_json", side_effect=_fake_fetcher(repos, commits)
    )


def test_load_exclusions_parses_corpus_and_file(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.toml"
    corpus.write_text('[[repos]]\nrepo = "Org/One"\n', encoding="utf-8")
    ex = tmp_path / "ex.txt"
    ex.write_text("# comment\n\nOrg/Two # inline\n", encoding="utf-8")
    assert load_exclusions(corpus, ex) == frozenset({"org/one", "org/two"})


def test_load_exclusions_raises_on_missing_paths(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.toml"
    corpus.write_text('[[repos]]\nrepo = "Org/One"\n', encoding="utf-8")
    missing_corpus = tmp_path / "missing-corpus.toml"
    missing_exclude = tmp_path / "missing-exclude.txt"

    with pytest.raises(FileNotFoundError):
        load_exclusions(missing_corpus)
    with pytest.raises(FileNotFoundError):
        load_exclusions(corpus, missing_exclude)
