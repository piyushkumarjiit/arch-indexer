from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "harvest-pr-telemetry.py"
_SPEC = importlib.util.spec_from_file_location("harvest_pr_telemetry", _SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
telemetry = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(telemetry)


class FakeClient:
    """In-memory GitHubClient stub for unit tests."""

    def __init__(self, artifacts: dict, reports: dict, comments: dict, states: dict) -> None:
        self._a, self._r, self._c, self._s = artifacts, reports, comments, states

    def list_pr_artifacts(self, repo: str) -> list[dict[str, Any]]:
        return list(self._a.get(repo, []))

    def download_artifact_report(self, repo: str, artifact_id: int) -> dict[str, Any] | None:
        return self._r.get((repo, artifact_id))

    def list_pr_comments(self, repo: str, pr_number: int) -> list[dict[str, Any]]:
        return list(self._c.get((repo, pr_number), []))

    def get_pr_state(self, repo: str, pr_number: int) -> dict[str, Any]:
        return dict(self._s.get((repo, pr_number), {}))


def _art(aid: int, name: str, expired: bool = False) -> dict[str, Any]:
    return {"id": aid, "name": name, "expired": expired}


def _rep(rid: str, repo: str, pr: int, tv: str, ts: str, findings: list[dict]) -> dict[str, Any]:
    return {
        "run_id": rid,
        "timestamp_utc": ts,
        "tool_version": tv,
        "repo": repo,
        "pr_number": pr,
        "findings": findings,
    }


def _f(
    fid: str,
    in_diff: bool = True,
    fp: str = "src/app.py",
    sup: bool = False,
    rsn: str | None = None,
) -> dict[str, Any]:
    return {
        "finding_id": fid,
        "category": "NEW_POTENTIAL_SECRET",
        "in_diff": in_diff,
        "file": fp,
        "suppressed": sup,
        "suppression_reason": rsn,
    }


def _c(cid: int, assoc: str, ts: str, body: str) -> dict[str, Any]:
    return {
        "id": cid,
        "author_association": assoc,
        "created_at": ts,
        "user": {"login": "u"},
        "body": body,
    }


T1, T2, T3 = "2026-12-09T01:00:00Z", "2026-12-09T02:00:00Z", "2026-12-09T03:00:00Z"


def test_slash_commands_author_association_filter() -> None:
    comments = [
        _c(1, "NONE", T1, "/arch-fp aabbcc112233 spoof\n/arch-miss NEW_DEAD_MODULE fake"),
        _c(2, "FIRST_TIME_CONTRIBUTOR", T1, "/arch-tp 112233445566 spoof"),
        _c(3, "OWNER", T1, "<!-- arch-indexer:pr-check:v1 -->\n/arch-fp aabbcc112233 bot"),
        _c(4, "OWNER", T2, "/arch-tp 112233445566 real bug\n/arch-miss NEW_DEPENDENCY_CYCLE miss"),
        _c(5, "MEMBER", T2, "/arch-fp aabbcc112233 test fixture"),
        _c(6, "COLLABORATOR", T3, "/arch-tp ddeeff001122 confirmed"),
    ]
    labels, misses = telemetry.parse_slash_commands(comments, "owner/repo", 7)
    assert labels["112233445566"]["label"] == "tp"
    assert labels["aabbcc112233"]["label"] == "fp"
    assert labels["aabbcc112233"]["label_reason"] == "test fixture"
    assert labels["ddeeff001122"]["label"] == "tp"
    assert len(misses) == 1 and misses[0]["category"] == "NEW_DEPENDENCY_CYCLE"


def test_disappeared_before_merge_not_counted_as_tp(tmp_path: Path) -> None:
    repo, sha = "owner/app", "1" * 40
    arts = [_art(10, "arch-indexer-pr-check-pr-5-a"), _art(11, "arch-indexer-pr-check-pr-5-b")]
    r1 = _rep("run-1", repo, 5, sha, T1, [_f("aaaa11112222"), _f("bbbb11112222")])
    r2 = _rep("run-2", repo, 5, sha, T2, [_f("bbbb11112222", sup=True, rsn="finding_id")])
    client = FakeClient(
        {repo: arts},
        {(repo, 10): r1, (repo, 11): r2},
        {(repo, 5): []},
        {(repo, 5): {"merged": True, "merged_at": T3}},
    )
    telemetry.harvest_repos([repo], tmp_path, client)
    rows = [json.loads(x) for x in (tmp_path / "findings.jsonl").read_text("utf-8").splitlines()]
    by_key = {(r["run_id"], r["finding_id"]): r for r in rows}
    assert by_key[("run-1", "aaaa11112222")]["disappeared_before_merge"] is True
    assert by_key[("run-1", "bbbb11112222")]["disappeared_before_merge"] is False
    assert by_key[("run-1", "aaaa11112222")]["label"] is None
    assert f"| {sha} | 1 | 0 | 0 | N/A | 1 (100.0%) |" in telemetry.generate_report(tmp_path)


def test_idempotent_harvest_no_duplicates(tmp_path: Path) -> None:
    repo, sha = "owner/app", "2" * 40
    arts = [
        _art(20, "arch-indexer-pr-check-pr-9-c"),
        _art(21, "other"),
        _art(22, "arch-indexer-pr-check-pr-9-old", True),
    ]
    c1 = _c(99, "OWNER", T1, "/arch-tp cccc11112222 valid\n/arch-miss NEW_DEAD_FE_ROUTE dead")
    client = FakeClient(
        {repo: arts},
        {(repo, 20): _rep("run-9", repo, 9, sha, T1, [_f("cccc11112222")])},
        {(repo, 9): [c1]},
        {(repo, 9): {"merged": False, "merged_at": None}},
    )
    telemetry.harvest_repos([repo], tmp_path, client)
    names = ("runs.jsonl", "findings.jsonl", "misses.jsonl")
    first = {n: len((tmp_path / n).read_text("utf-8").splitlines()) for n in names}
    assert first == {"runs.jsonl": 1, "findings.jsonl": 1, "misses.jsonl": 1}
    telemetry.harvest_repos([repo], tmp_path, client)
    assert {n: len((tmp_path / n).read_text("utf-8").splitlines()) for n in names} == first


def test_report_grouped_by_tool_version_and_in_diff(tmp_path: Path, capsys: Any) -> None:
    repo, sha_a, sha_b = "owner/baymap", "a" * 40, "b" * 40
    arts = [_art(30, "arch-indexer-pr-check-pr-1-a"), _art(31, "arch-indexer-pr-check-pr-2-b")]
    r1 = _rep(
        "run-a",
        repo,
        1,
        sha_a,
        T1,
        [
            _f("111111aaaaaa", True, "backend/api/a.go"),
            _f("222222aaaaaa", False, "backend/api/b.go"),
        ],
    )
    r2 = _rep("run-b", repo, 2, sha_b, T2, [_f("333333bbbbbb", True, "backend/api/c.go")])
    c1 = _c(101, "COLLABORATOR", T1, "/arch-tp 111111aaaaaa real\n/arch-fp 222222aaaaaa noisy")
    c2 = _c(102, "OWNER", T2, "/arch-tp 333333bbbbbb real")
    client = FakeClient(
        {repo: arts},
        {(repo, 30): r1, (repo, 31): r2},
        {(repo, 1): [c1], (repo, 2): [c2]},
        {
            (repo, 1): {"merged": True, "merged_at": T3},
            (repo, 2): {"merged": True, "merged_at": T3},
        },
    )
    rc = telemetry.main(["--repos", repo, "--out-dir", str(tmp_path), "--report"], client=client)
    assert rc == 0
    out = capsys.readouterr().out
    assert f"| {sha_a} | 2 | 1 | 1 | 50.0% | 0 (0.0%) |" in out
    assert f"| {sha_b} | 1 | 1 | 0 | 100.0% | 0 (0.0%) |" in out
    assert "| true | 2 | 2 | 0 | 100.0% | 0 (0.0%) |" in out
    assert "| false | 1 | 0 | 1 | 0.0% | 0 (0.0%) |" in out
    assert "| owner/baymap | NEW_POTENTIAL_SECRET | backend/api/... | 1 |" in out


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "--method DELETE",
        "/users/octocat",
        "/repos/owner/repo/",
        "/repos/owner/repo/pulls/1;whoami",
        "/repos/owner/repo/pulls/1\n",
        "/repos/../other/pulls/1",
        "https://example.com/repos/owner/repo/pulls/1",
    ],
)
def test_gh_cli_client_rejects_invalid_endpoint(bad_endpoint: str) -> None:
    client = telemetry.GhCliClient()
    with pytest.raises(ValueError, match="Invalid GitHub API endpoint"):
        client._gh_api_json(bad_endpoint)


def test_gh_cli_client_rejects_invalid_repo_in_download() -> None:
    client = telemetry.GhCliClient()
    with pytest.raises(ValueError, match="Invalid GitHub API endpoint"):
        client.download_artifact_report("../evil", 1)


def test_post_merge_run_not_marked_disappeared(tmp_path: Path) -> None:
    repo, sha = "owner/app", "3" * 40
    arts = [_art(40, "arch-indexer-pr-check-pr-8-a"), _art(41, "arch-indexer-pr-check-pr-8-b")]
    r_pre = _rep("run-pre", repo, 8, sha, T1, [_f("aaaa11112222")])
    r_post = _rep("run-post", repo, 8, sha, T3, [_f("bbbb11112222")])
    client = FakeClient(
        {repo: arts},
        {(repo, 40): r_pre, (repo, 41): r_post},
        {(repo, 8): []},
        {(repo, 8): {"merged": True, "merged_at": T2}},
    )
    telemetry.harvest_repos([repo], tmp_path, client)
    rows = [json.loads(x) for x in (tmp_path / "findings.jsonl").read_text("utf-8").splitlines()]
    by_key = {(r["run_id"], r["finding_id"]): r for r in rows}
    assert by_key[("run-pre", "aaaa11112222")]["disappeared_before_merge"] is False
    assert by_key[("run-post", "bbbb11112222")]["disappeared_before_merge"] is False


def test_null_fields_fall_back_to_defaults(tmp_path: Path) -> None:
    repo = "owner/app"
    arts = [_art(50, "arch-indexer-pr-check-pr-12-a"), _art(51, "arch-indexer-pr-check-pr-12-b")]
    r1 = {
        "run_id": "run-null-1",
        "timestamp_utc": None,
        "tool_version": None,
        "repo": repo,
        "pr_number": 12,
        "summary": None,
        "findings": [
            {
                "finding_id": None,
                "category": "NEW_DEAD_MODULE",
                "file": None,
            },
            {
                "finding_id": "deadbeef1111",
                "category": None,
                "severity": None,
                "in_diff": None,
                "file": None,
                "suppressed": False,
            },
        ],
    }
    r2 = {
        "run_id": "run-null-2",
        "timestamp_utc": T1,
        "tool_version": "4" * 40,
        "repo": repo,
        "pr_number": 12,
        "findings": None,
    }
    c1 = _c(201, "OWNER", T1, "/arch-fp deadbeef1111 module level")
    client = FakeClient(
        {repo: arts},
        {(repo, 50): r1, (repo, 51): r2},
        {(repo, 12): [c1]},
        {(repo, 12): {"merged": False, "merged_at": None}},
    )
    counts = telemetry.harvest_repos([repo], tmp_path, client)
    assert counts["findings"] == 1
    rows = [json.loads(x) for x in (tmp_path / "findings.jsonl").read_text("utf-8").splitlines()]
    assert rows[0]["finding_id"] == "deadbeef1111"
    assert rows[0]["tool_version"] == "unknown"
    assert rows[0]["category"] == "UNKNOWN"
    assert rows[0]["severity"] == "unknown"
    assert rows[0]["in_diff"] is True
    report = telemetry.generate_report(tmp_path)
    assert "| owner/app | UNKNOWN | <unknown> | 1 |" in report
    assert "None" not in report


def test_multi_push_pr_dedupes_in_report_preserving_raw_jsonl(tmp_path: Path) -> None:
    repo, sha = "owner/app", "5" * 40
    t4 = "2026-12-09T04:00:00Z"
    arts = [
        _art(60, "arch-indexer-pr-check-pr-15-a"),
        _art(61, "arch-indexer-pr-check-pr-15-b"),
        _art(62, "arch-indexer-pr-check-pr-15-c"),
    ]
    fp_finding = _f("ffff11112222", True, "backend/api/x.go")
    tp_finding = _f("eeee11112222", True, "backend/api/y.go")
    r1 = _rep("run-15-1", repo, 15, sha, T1, [fp_finding, tp_finding])
    r2 = _rep("run-15-2", repo, 15, sha, T2, [fp_finding])
    r3 = _rep("run-15-3", repo, 15, sha, T3, [fp_finding])
    c1 = _c(301, "OWNER", T1, "/arch-fp ffff11112222 persistent fp\n/arch-tp eeee11112222 fixed")
    client = FakeClient(
        {repo: arts},
        {(repo, 60): r1, (repo, 61): r2, (repo, 62): r3},
        {(repo, 15): [c1]},
        {(repo, 15): {"merged": True, "merged_at": t4}},
    )
    counts = telemetry.harvest_repos([repo], tmp_path, client)
    assert counts["findings"] == 4
    report = telemetry.generate_report(tmp_path)
    assert f"| {sha} | 2 | 1 | 1 | 50.0% | 1 (50.0%) |" in report
    assert "| owner/app | NEW_POTENTIAL_SECRET | backend/api/... | 1 |" in report
