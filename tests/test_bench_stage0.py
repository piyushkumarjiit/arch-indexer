"""Stage 0 (S0-4) tests for benchmark --keys-dir, --tier1, role='dev', and silent_miss."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from arch_indexer.bench.fetch import VALID_TRACKS, load_corpus
from arch_indexer.bench.run import main as run_main
from arch_indexer.bench.run import run_benchmark
from arch_indexer.bench.score import score_repo
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _create_bare_repo(tmp_path: Path, name: str = "seed") -> tuple[Path, str]:
    work = tmp_path / f"{name}_work"
    bare = tmp_path / f"{name}.git"
    work.mkdir()
    _git(work, "init")
    _git(work, "config", "user.email", "bench@example.com")
    _git(work, "config", "user.name", "Bench")
    (work / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n",
        encoding="utf-8",
    )
    _git(work, "add", "app.py")
    _git(work, "commit", "-m", "initial")
    sha = _git(work, "rev-parse", "HEAD")
    subprocess.run(
        ["git", "clone", "--bare", str(work), str(bare)],
        check=True,
        capture_output=True,
    )
    return bare, sha


def _write_key_file(path: Path, data: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _write_single_entry_corpus(
    path: Path,
    *,
    slug: str,
    repo: Path,
    sha: str,
    track: str,
    key_sha256: str = "",
    key_path: str | None = None,
    role: str | None = None,
) -> None:
    lines = [
        'schema_version = "2.1"',
        "[[repos]]",
        f'slug = "{slug}"',
        f'repo = "{repo}"',
        f'sha = "{sha}"',
        f'track = "{track}"',
        'size_class = "small"',
        'languages = ["python"]',
        "framework_versions = {}",
        'license = "MIT"',
    ]
    if role is not None:
        lines.append(f'role = "{role}"')
    if key_path is not None:
        lines.append(f'key_path = "{key_path}"')
    if key_sha256:
        lines.append(f'key_sha256 = "{key_sha256}"')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build_routes_db(db_path: Path, routes: list[tuple[str, str, str]]) -> None:
    """Create an IndexStore DB with the given (method, path, handler) HTTP entrypoints."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with IndexStore(db_path) as store:
        store.insert_files(
            [
                {
                    "path": "app/api.py",
                    "language": "python",
                    "sha256": "abc",
                    "line_count": 40,
                    "module": "app.api",
                    "tier": "tree-sitter",
                    "unit_id": "u1",
                    "ecosystem": "pypi",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": handler,
                    "method": method,
                    "route_or_trigger": route_path,
                    "file_path": "app/api.py",
                    "line": idx + 1,
                    "symbol_fqname": f"app.api.{handler}",
                }
                for idx, (method, route_path, handler) in enumerate(routes)
            ]
        )


def test_valid_tracks_includes_holdout_v3_tracks(tmp_path: Path) -> None:
    expected_new = {"holdout_v3a", "holdout_v3b", "holdout_v3_wild"}
    assert expected_new.issubset(VALID_TRACKS)

    sha = "a" * 40
    corpus = tmp_path / "holdout_v3.toml"
    corpus.write_text(
        "\n".join(
            f'''[[repos]]
slug = "repo-{track}"
repo = "org/repo-{track}"
sha = "{sha}"
track = "{track}"
size_class = "small"
languages = ["python"]
framework_versions = {{}}
license = "MIT"
key_sha256 = "{"b" * 64}"
'''
            for track in sorted(expected_new)
        ),
        encoding="utf-8",
    )

    all_entries = load_corpus(corpus)
    assert {e.track for e in all_entries} == expected_new
    for track in sorted(expected_new):
        filtered = load_corpus(corpus, track=track)
        assert [e.slug for e in filtered] == [f"repo-{track}"]


def test_corpus_demoted_entries_have_role_dev_and_keep_tracks() -> None:
    corpus_path = REPO_ROOT / "benchmarks" / "corpus.toml"
    raw_repos = tomllib.loads(corpus_path.read_text(encoding="utf-8"))["repos"]
    entries = load_corpus(corpus_path)

    assert len(entries) == 32
    demoted_tracks = {"holdout_v2", "holdout_csharp"}

    raw_demoted = [r for r in raw_repos if r["track"] in demoted_tracks]
    raw_other = [r for r in raw_repos if r["track"] not in demoted_tracks]
    assert len(raw_demoted) == 13
    assert all(r.get("role") == "dev" for r in raw_demoted)
    assert all(r.get("role") != "dev" for r in raw_other)

    loaded_demoted = [e for e in entries if e.track in demoted_tracks]
    loaded_other = [e for e in entries if e.track not in demoted_tracks]
    assert len(loaded_demoted) == 13
    assert all(e.role == "dev" for e in loaded_demoted)
    assert all(e.role != "dev" for e in loaded_other)


def test_keys_dir_direct_track_layout_and_priority(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    keys_dir = tmp_path / "keys"
    key_data = {
        "http_routes": [
            {"id": "RT-1", "method": "GET", "path": "/api/items", "handler_symbol": "list_items"},
            {"id": "RT-2", "method": "POST", "path": "/api/items", "handler_symbol": "create_item"},
        ],
        "entrypoints": [],
    }
    expected_sha = _write_key_file(keys_dir / "holdout_v2" / "mini-py.json", key_data)
    # Decoy in another subdir must not cause ambiguity when <dir>/<track>/<slug>.json exists.
    _write_key_file(keys_dir / "other_dir" / "mini-py.json", {"http_routes": [], "decoy": True})

    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(
        corpus,
        slug="mini-py",
        repo=bare,
        sha=sha,
        track="holdout_v2",
        key_sha256=expected_sha,
    )
    out_json = tmp_path / "out.json"

    rc = run_main(
        [
            "--corpus",
            str(corpus),
            "--keys-dir",
            str(keys_dir),
            "--scratch",
            str(tmp_path / "scratch"),
            "--out",
            str(out_json),
            "--timeout-sec",
            "60",
        ]
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    repo_res = payload["repos"]["mini-py"]
    assert repo_res["status"] == "PASS"
    assert repo_res["scores"]["http_routes"]["fn"] == 2
    assert repo_res["scores"]["http_routes"]["recall"] == 0.0
    assert repo_res["silent_miss"] is True


def test_keys_dir_recursive_fallback_layout(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    keys_dir = tmp_path / "keys"
    key_data = {
        "http_routes": [
            {"id": "RT-1", "method": "GET", "path": "/health", "handler_symbol": "health"},
        ],
        "entrypoints": [],
    }
    expected_sha = _write_key_file(keys_dir / "archive" / "nested" / "mini-py.json", key_data)

    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(
        corpus,
        slug="mini-py",
        repo=bare,
        sha=sha,
        track="holdout_v2",
        key_sha256=expected_sha,
    )
    out_json = tmp_path / "out.json"

    rc = run_main(
        [
            "--corpus",
            str(corpus),
            "--keys-dir",
            str(keys_dir),
            "--scratch",
            str(tmp_path / "scratch"),
            "--out",
            str(out_json),
            "--timeout-sec",
            "60",
        ]
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    repo_res = payload["repos"]["mini-py"]
    assert repo_res["status"] == "PASS"
    assert repo_res["scores"]["http_routes"]["fn"] == 1
    assert repo_res["silent_miss"] is True


def test_keys_dir_relative_path_from_different_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    corpus_dir = tmp_path / "project" / "benchmarks"
    corpus_dir.mkdir(parents=True)
    corpus = corpus_dir / "corpus.toml"

    caller_cwd = tmp_path / "caller_cwd"
    caller_cwd.mkdir()
    key_data = {
        "http_routes": [
            {"id": "RT-1", "method": "GET", "path": "/api/items", "handler_symbol": "list_items"},
        ],
        "entrypoints": [],
    }
    expected_sha = _write_key_file(
        caller_cwd / "rel_keys" / "holdout_v2" / "mini-py.json", key_data
    )
    _write_single_entry_corpus(
        corpus,
        slug="mini-py",
        repo=bare,
        sha=sha,
        track="holdout_v2",
        key_sha256=expected_sha,
    )
    out_json = tmp_path / "out.json"
    recorded_cmds: list[list[str]] = []
    fake_cmd = _make_fake_timed_cmd(recorded_cmds, [("u-py", "python", "tree-sitter", 1)])

    monkeypatch.chdir(caller_cwd)
    with (
        patch("arch_indexer.bench.run.run_timed_cmd", side_effect=fake_cmd),
        patch("arch_indexer.bench.run._check_edit_equivalence", return_value={"passed": True}),
    ):
        rc = run_main(
            [
                "--corpus",
                str(corpus),
                "--keys-dir",
                "rel_keys",
                "--scratch",
                str(tmp_path / "scratch"),
                "--out",
                str(out_json),
                "--timeout-sec",
                "60",
            ]
        )

    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    repo_res = payload["repos"]["mini-py"]
    assert repo_res["status"] == "PASS"
    assert repo_res["scores"]["http_routes"]["fn"] == 1
    assert repo_res["silent_miss"] is True


def test_keys_dir_missing_key_raises_error(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    keys_dir = tmp_path / "keys"
    _write_key_file(keys_dir / "holdout_v2" / "some-other-repo.json", {"http_routes": []})

    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(
        corpus,
        slug="mini-py",
        repo=bare,
        sha=sha,
        track="holdout_v2",
        key_sha256="c" * 64,
    )

    with pytest.raises((FileNotFoundError, ValueError, RuntimeError)):
        run_benchmark(
            corpus,
            tmp_path / "scratch",
            tmp_path / "out.json",
            timeout_sec=60,
            keys_dir=keys_dir,
        )


def test_keys_dir_ambiguous_key_raises_error(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    keys_dir = tmp_path / "keys"
    sha_a = _write_key_file(keys_dir / "batch_a" / "mini-py.json", {"http_routes": []})
    _write_key_file(keys_dir / "batch_b" / "mini-py.json", {"http_routes": []})

    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(
        corpus,
        slug="mini-py",
        repo=bare,
        sha=sha,
        track="holdout_v2",
        key_sha256=sha_a,
    )

    with pytest.raises((ValueError, RuntimeError)):
        run_benchmark(
            corpus,
            tmp_path / "scratch",
            tmp_path / "out.json",
            timeout_sec=60,
            keys_dir=keys_dir,
        )


def test_keys_dir_bad_sha256_raises_error(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    keys_dir = tmp_path / "keys"
    _write_key_file(keys_dir / "holdout_v2" / "mini-py.json", {"http_routes": []})

    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(
        corpus,
        slug="mini-py",
        repo=bare,
        sha=sha,
        track="holdout_v2",
        key_sha256="0" * 64,
    )

    with pytest.raises((ValueError, RuntimeError)):
        run_benchmark(
            corpus,
            tmp_path / "scratch",
            tmp_path / "out.json",
            timeout_sec=60,
            keys_dir=keys_dir,
        )


def _make_fake_timed_cmd(
    recorded_cmds: list[list[str]],
    units: list[tuple[str, str, str, int]],
):
    def fake_run_timed_cmd(
        cmd: list[str],
        timeout_sec: int,
        rss_file: Path | None = None,
    ) -> tuple[int, float, float | None, str, str, bool]:
        recorded_cmds.append(list(cmd))
        if "index" in cmd:
            repo_dir = Path(cmd[cmd.index("index") + 1])
            cache_dir = Path(cmd[cmd.index("--cache-dir") + 1])
            docs_dir = Path(cmd[cmd.index("--docs-dir") + 1])
            docs_dir.mkdir(parents=True, exist_ok=True)
            (docs_dir / "graph.json").write_text(
                json.dumps({"files": [], "nodes": [], "edges": [], "coverage_diagnostics": []}),
                encoding="utf-8",
            )
            cache_paths = RepoCachePaths.from_repo(repo_dir, cache_dir)
            cache_paths.index_delta_json.parent.mkdir(parents=True, exist_ok=True)
            cache_paths.index_delta_json.write_text(
                json.dumps({"counts": {"files_added": 0, "files_changed": 0, "files_deleted": 0}}),
                encoding="utf-8",
            )
            with IndexStore(cache_paths.index_db) as store:
                for unit_id, lang, tier, files_count in units:
                    store.insert_unit_record(
                        unit_id=unit_id,
                        language=lang,
                        tier=tier,
                        files_count=files_count,
                        fallback_reason=None if tier == "scip" else "scip_missing",
                    )
            return 0, 0.1, 12.0, "", "", False
        if "check-arch" in cmd:
            return 0, 0.05, None, json.dumps({"ai_audit": {}}), "", False
        return 0, 0.05, None, "", "", False

    return fake_run_timed_cmd


def test_tier1_omits_offline_and_records_tier_and_unit_counts(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(corpus, slug="mini-py", repo=bare, sha=sha, track="core")
    out_json = tmp_path / "out.json"

    recorded_cmds: list[list[str]] = []
    units = [
        ("u-py", "python", "scip", 4),
        ("u-ts", "typescript", "scip", 3),
        ("u-go", "go", "tree-sitter", 2),
    ]
    fake_cmd = _make_fake_timed_cmd(recorded_cmds, units)

    with (
        patch("arch_indexer.bench.run.run_timed_cmd", side_effect=fake_cmd),
        patch("arch_indexer.bench.run._check_edit_equivalence", return_value={"passed": True}),
    ):
        rc = run_main(
            [
                "--corpus",
                str(corpus),
                "--scratch",
                str(tmp_path / "scratch"),
                "--out",
                str(out_json),
                "--tier1",
                "--timeout-sec",
                "60",
            ]
        )

    assert rc == 0
    index_cmds = [c for c in recorded_cmds if "index" in c]
    assert index_cmds, "expected at least one index command"
    for cmd in index_cmds:
        assert "--offline" not in cmd

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["tier"] == "1-with-2-fallback"
    repo_res = payload["repos"]["mini-py"]
    assert repo_res["status"] == "PASS"
    assert repo_res["unit_tiers"] == {"scip": 2, "tree-sitter": 1}


def test_default_tier2_passes_offline_and_records_2_only(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    corpus = tmp_path / "corpus.toml"
    _write_single_entry_corpus(corpus, slug="mini-py", repo=bare, sha=sha, track="core")
    out_json = tmp_path / "out.json"

    recorded_cmds: list[list[str]] = []
    fake_cmd = _make_fake_timed_cmd(recorded_cmds, [("u-py", "python", "tree-sitter", 1)])

    with (
        patch("arch_indexer.bench.run.run_timed_cmd", side_effect=fake_cmd),
        patch("arch_indexer.bench.run._check_edit_equivalence", return_value={"passed": True}),
    ):
        rc = run_main(
            [
                "--corpus",
                str(corpus),
                "--scratch",
                str(tmp_path / "scratch"),
                "--out",
                str(out_json),
                "--timeout-sec",
                "60",
            ]
        )

    assert rc == 0
    index_cmds = [c for c in recorded_cmds if "index" in c]
    assert index_cmds
    for cmd in index_cmds:
        assert "--offline" in cmd

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["tier"] == "2-only"


@pytest.mark.parametrize(
    ("key_count", "matched_count", "diag_count", "expected_silent_miss"),
    [
        (0, 0, 0, False),  # key_routes == 0 -> never a silent miss
        (4, 0, 0, True),  # 0.00 < 0.50, diags == 0 -> silent miss
        (4, 1, 0, True),  # 0.25 < 0.50, diags == 0 -> silent miss
        (5, 2, 0, True),  # 0.40 < 0.50, diags == 0 -> silent miss
        (4, 2, 0, False),  # 0.50 boundary (not < 0.50), diags == 0 -> not silent miss
        (4, 3, 0, False),  # 0.75 >= 0.50, diags == 0 -> not silent miss
        (4, 0, 1, False),  # 0.00 < 0.50, diags == 1 -> reported, not silent
        (5, 2, 1, False),  # 0.40 < 0.50, diags == 1 -> reported, not silent
    ],
)
def test_silent_miss_thresholds_and_diagnostics(
    tmp_path: Path,
    key_count: int,
    matched_count: int,
    diag_count: int,
    expected_silent_miss: bool,
) -> None:
    db_path = tmp_path / "index.db"
    all_routes = [("GET", f"/api/r{i}", f"handler_{i}") for i in range(key_count)]
    _build_routes_db(db_path, all_routes[:matched_count])

    key_data = {
        "http_routes": [
            {"id": f"RT-{i}", "method": m, "path": p, "handler_symbol": h}
            for i, (m, p, h) in enumerate(all_routes)
        ]
    }
    diags = [
        {
            "unit_id": f"u{i}",
            "framework": "vertx-web",
            "reason": "unsupported_framework",
        }
        for i in range(diag_count)
    ]
    graph = {"files": [], "nodes": [], "edges": [], "coverage_diagnostics": diags}

    res = score_repo(key_data, graph=graph, db_path=db_path)
    assert res["silent_miss"] is expected_silent_miss


def test_silent_miss_false_when_only_out_of_scope_key_routes(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _build_routes_db(db_path, [])
    key_data = {
        "http_routes": [
            {
                "id": "RT-OPT",
                "method": "GET",
                "path": "/debug",
                "note": "disabled; default false",
            }
        ]
    }
    graph = {"files": [], "nodes": [], "edges": [], "coverage_diagnostics": []}

    res = score_repo(key_data, graph=graph, db_path=db_path)
    assert res["silent_miss"] is False
