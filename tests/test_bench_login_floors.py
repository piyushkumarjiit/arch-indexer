"""Tests for login scoring, negative-control not_tested reasons, and recall floors/waivers."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.bench.compare import check_floors, compare_runs, load_waivers
from arch_indexer.bench.compare import main as compare_main
from arch_indexer.bench.fetch import load_corpus
from arch_indexer.bench.run import main as run_main
from arch_indexer.bench.score import compute_totals, format_login_summary, score_repo
from arch_indexer.core.store import IndexStore

REPO_ROOT = Path(__file__).resolve().parent.parent


def _seed_routes(
    db_path: Path,
    routes: list[tuple[str, str, str, str, str]],
) -> None:
    """Seed index.db with files and HTTP entrypoints: (method, path, sym, file_path, auth_json)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    seen_files: set[str] = set()
    file_rows = []
    for _, _, _, fp, _ in routes:
        if fp not in seen_files:
            seen_files.add(fp)
            file_rows.append(
                {
                    "path": fp,
                    "language": "python",
                    "sha256": "abc",
                    "line_count": 30,
                    "module": fp.replace("/", ".").removesuffix(".py"),
                    "tier": "tree-sitter",
                    "unit_id": "u1",
                    "ecosystem": "pypi",
                }
            )
    with IndexStore(db_path) as store:
        if file_rows:
            store.insert_files(file_rows)
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": sym,
                    "method": method,
                    "route_or_trigger": path,
                    "file_path": fp,
                    "line": idx + 1,
                    "symbol_fqname": sym,
                    "auth_symbols_json": auth_json,
                }
                for idx, (method, path, sym, fp, auth_json) in enumerate(routes)
            ]
        )


def test_login_auth_levels_and_invalid_rejection(tmp_path: Path) -> None:
    """Each auth_level (required, optional, conditional, none) and auth_expected fallback."""
    db_path = tmp_path / "index.db"
    _seed_routes(
        db_path,
        [
            ("POST", "/req-hit", "h1", "app/a.py", '["require_auth"]'),
            ("POST", "/req-pub", "h2", "app/a.py", "[]"),
            ("GET", "/pub-ok", "h3", "app/a.py", "[]"),
            ("POST", "/pub-fp", "h4", "app/a.py", '["require_auth"]'),
            ("GET", "/opt", "h5", "app/a.py", '["require_auth"]'),
            ("POST", "/cond", "h6", "app/a.py", "[]"),
            ("GET", "/override", "h7", "app/a.py", '["require_auth"]'),
        ],
    )
    key_data = {
        "http_routes": [
            {"id": "1", "method": "POST", "path": "/req-hit", "auth_expected": True},
            {"id": "2", "method": "POST", "path": "/req-pub", "auth_level": "required"},
            {"id": "3", "method": "POST", "path": "/req-miss", "auth_level": "required"},
            {"id": "4", "method": "GET", "path": "/pub-ok", "auth_expected": False},
            {"id": "5", "method": "POST", "path": "/pub-fp", "auth_level": "none"},
            {"id": "6", "method": "GET", "path": "/opt", "auth_level": "optional"},
            {"id": "7", "method": "POST", "path": "/cond", "auth_level": "conditional"},
            # auth_level overrides auth_expected=True
            {
                "id": "8",
                "method": "GET",
                "path": "/override",
                "auth_expected": True,
                "auth_level": "optional",
            },
        ]
    }
    res = score_repo(key_data, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path)
    login = res["scores"]["login"]
    assert (login["tp"], login["fp"], login["fn"]) == (1, 1, 2)
    assert login["recall"] == pytest.approx(1 / 3, abs=1e-4)
    assert login["precision"] == pytest.approx(0.5, abs=1e-4)

    ld = res["login_details"]
    assert ld["counts"] == {"required": 3, "public": 2, "optional": 2, "conditional": 1}
    assert ld["missed_shown_public"] == 1
    assert ld["missed_route_not_found"] == 1
    assert ld["public_shown_protected"] == 1

    totals = compute_totals({"repo-a": res})
    assert totals["categories"]["login"]["tp"] == 1
    assert totals["login"]["counts"]["optional"] == 2
    summary = format_login_summary({"repos": {"repo-a": res}, "totals": totals})
    assert "missed_shown_public=1" in summary
    assert "missed_route_not_found=1" in summary
    assert "public_shown_protected=1/2" in summary
    assert "optional=2, conditional=1" in summary

    bad_key = {"http_routes": [{"id": "bad", "method": "GET", "path": "/x", "auth_level": "maybe"}]}
    with pytest.raises(ValueError, match="Invalid auth_level"):
        score_repo(bad_key, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path)


def test_login_any_row_and_any_method_and_duplicates(tmp_path: Path) -> None:
    """Any matching emitted row protects the route; ANY matches either way; duplicates excluded."""
    db_path = tmp_path / "index.db"
    # First row for POST /items is unprotected and matches handler; second row is protected.
    # 1-to-1 http_routes matching would pick row 0, but login must check ALL matching rows.
    _seed_routes(
        db_path,
        [
            ("POST", "/items/{id}", "create_item", "app/a.py", "[]"),
            ("POST", "/items/:itemId", "auth_mw", "app/a.py", '["jwt_guard"]'),
            ("ANY", "/proxy", "gw", "app/a.py", '["api_key"]'),
            ("DELETE", "/admin", "del_admin", "app/a.py", '["admin_only"]'),
        ],
    )
    key_data = {
        "http_routes": [
            {
                "id": "1",
                "method": "POST",
                "path": "/items/{id}",
                "handler_symbol": "create_item",
                "auth_expected": True,
            },
            # Duplicate of normalized (POST, /items/*)
            {
                "id": "2",
                "method": "POST",
                "path": "/items/:userId/",
                "handler_symbol": "create_item",
                "auth_expected": True,
            },
            # Out of scope
            {
                "id": "3",
                "method": "GET",
                "path": "/ex",
                "file": "examples/demo.py",
                "auth_expected": True,
            },
            # Key specific method matched by emitted ANY
            {"id": "4", "method": "GET", "path": "/proxy", "auth_expected": True},
            # Key ANY matched by emitted DELETE
            {"id": "5", "method": "ANY", "path": "/admin", "auth_expected": True},
        ]
    }
    res = score_repo(key_data, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path)
    login = res["scores"]["login"]
    assert (login["tp"], login["fp"], login["fn"]) == (3, 0, 0)
    assert res["login_details"]["labels"] == {
        "total": 5,
        "out_of_scope": 1,
        "duplicates": 1,
        "in_scope": 3,
    }


def test_negative_controls_not_tested_reasons_and_allowlist(tmp_path: Path) -> None:
    """Test file_skipped, route_not_found, shown_protected, non_mutating, allowlist, failed."""
    db_path = tmp_path / "index.db"
    _seed_routes(
        db_path,
        [
            # File with a protected sibling -> allowlist_passed for /login, failed for /unprot
            ("POST", "/api/protected", "prot_fn", "app/auth.py", '["require_auth"]'),
            ("POST", "/api/login", "login_fn", "app/auth.py", "[]"),
            ("POST", "/api/unprot", "unprot_fn", "app/auth.py", "[]"),
            # Route shown protected
            ("POST", "/api/register", "reg_fn", "app/auth.py", '["false_auth"]'),
            # File with NO login data -> file_skipped
            ("POST", "/api/public-form", "form_fn", "app/forms.py", "[]"),
            # Non-mutating route
            ("GET", "/health", "health_fn", "app/auth.py", "[]"),
        ],
    )
    key_data = {
        "negative_controls": [
            {"id": "NC-1", "kind": "not_unprotected_route", "method": "POST", "path": "/api/login"},
            {
                "id": "NC-2",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/unprot",
            },
            {
                "id": "NC-3",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/register",
            },
            {
                "id": "NC-4",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/public-form",
            },
            {
                "id": "NC-5",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/missing",
            },
            {"id": "NC-6", "kind": "not_unprotected_route", "method": "GET", "path": "/health"},
        ]
    }
    audit_payload = {
        "ai_audit": {"unprotected_mutating_routes": [{"method": "POST", "route": "/api/unprot"}]}
    }
    res = score_repo(
        key_data,
        graph={"files": [], "nodes": [], "edges": []},
        db_path=db_path,
        audit_payload=audit_payload,
    )
    nc = res["negative_controls"]
    assert nc["total"] == 6
    assert nc["passed"] == 1
    assert nc["allowlist_passed"] == 1
    assert nc["failed"] == 1
    assert nc["not_tested"] == 4
    assert nc["not_tested_reasons"] == {
        "file_skipped": 1,
        "route_not_found": 1,
        "shown_protected": 1,
        "non_mutating": 1,
    }


def test_negative_controls_any_method_and_empty_file_path(tmp_path: Path) -> None:
    """ANY/non-mutating emitted routes and empty file_path must not be misclassified."""
    db_path = tmp_path / "index.db"
    _seed_routes(
        db_path,
        [
            ("POST", "/api/protected", "prot_fn", "app/auth.py", '["require_auth"]'),
            # Emitted GET in a file with login, matched by NC with method=ANY -> non_mutating
            ("GET", "/api/status", "status_fn", "app/auth.py", "[]"),
            # Emitted ANY in a file with login, matched by NC with method=POST -> non_mutating
            ("ANY", "/api/webhook", "hook_fn", "app/auth.py", "[]"),
            # Emitted protected GET + unprotected POST for same path,
            # NC method=ANY -> allowlist_passed
            ("GET", "/api/mixed", "mixed_get", "app/auth.py", '["require_auth"]'),
            ("POST", "/api/mixed", "mixed_post", "app/auth.py", "[]"),
            # Empty file_path on protected route must not allowlist
            # empty file_path on unprotected POST
            ("POST", "/api/nofile-prot", "nf_prot", "", '["require_auth"]'),
            ("POST", "/api/nofile-unprot", "nf_unprot", "", "[]"),
        ],
    )
    key_data = {
        "negative_controls": [
            {
                "id": "NC-ANY-GET",
                "kind": "not_unprotected_route",
                "method": "ANY",
                "path": "/api/status",
            },
            {
                "id": "NC-POST-ANY",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/webhook",
            },
            {
                "id": "NC-MIXED",
                "kind": "not_unprotected_route",
                "method": "ANY",
                "path": "/api/mixed",
            },
            {
                "id": "NC-NOFILE",
                "kind": "not_unprotected_route",
                "method": "POST",
                "path": "/api/nofile-unprot",
            },
        ]
    }
    res = score_repo(
        key_data,
        graph={"files": [], "nodes": [], "edges": []},
        db_path=db_path,
        audit_payload={"ai_audit": {"unprotected_mutating_routes": []}},
    )
    nc = res["negative_controls"]
    assert nc["total"] == 4
    assert nc["passed"] == 1
    assert nc["allowlist_passed"] == 1
    assert nc["failed"] == 0
    assert nc["not_tested"] == 3
    assert nc["not_tested_reasons"] == {
        "file_skipped": 1,
        "route_not_found": 0,
        "shown_protected": 0,
        "non_mutating": 2,
    }


def _make_payload(repo_slug: str, login_recall: float, req_count: int = 10) -> dict:
    tp = int(round(login_recall * req_count))
    fn = req_count - tp
    return {
        "repos": {
            repo_slug: {
                "status": "PASS",
                "scores": {
                    "http_routes": {"tp": 10, "fp": 0, "fn": 0, "recall": 1.0, "precision": 1.0},
                    "login": {
                        "tp": tp,
                        "fp": 0,
                        "fn": fn,
                        "recall": login_recall,
                        "precision": 1.0,
                    },
                },
            }
        },
        "summary": {"total": 1, "passed": 1, "failed": 0},
    }


def test_floors_and_waivers_enforcement(tmp_path: Path) -> None:
    """Zero login without waiver fails; with waiver passes; stale fails; no --waivers warns."""
    zero_payload = _make_payload("repo-a", 0.0)
    passing_payload = _make_payload("repo-a", 0.8)

    # Without --waivers, compare_runs keeps today's warnings and passes self-compare.
    ok_warn, report_warn = compare_runs(zero_payload, zero_payload)
    assert ok_warn is True
    assert "Warnings:" in report_warn
    assert "login.recall 0.0% <50% floor" in report_warn

    waivers_p = tmp_path / "waivers.toml"
    waivers_p.write_text(
        '[[waivers]]\nrepo = "repo-a"\ncategory = "login"\n'
        'reason = "pending"\nremoved_by = "PR 7"\n',
        encoding="utf-8",
    )
    other_waivers_p = tmp_path / "other_waivers.toml"
    other_waivers_p.write_text(
        '[[waivers]]\nrepo = "repo-b"\ncategory = "login"\n'
        'reason = "pending"\nremoved_by = "PR 7"\n',
        encoding="utf-8",
    )

    # Zero login without matching waiver fails (both check_floors and compare_runs).
    ok_no_w, rep_no_w = check_floors(zero_payload, other_waivers_p)
    assert ok_no_w is False
    assert "Floor failures:" in rep_no_w
    ok_cmp_no_w, _ = compare_runs(zero_payload, zero_payload, waivers_path=other_waivers_p)
    assert ok_cmp_no_w is False

    # With matching waiver passes.
    ok_w, rep_w = check_floors(zero_payload, waivers_p)
    assert ok_w is True
    assert "Waived floors:" in rep_w
    ok_cmp_w, _ = compare_runs(zero_payload, zero_payload, waivers_path=waivers_p)
    assert ok_cmp_w is True

    # Stale waiver (repo now >= 50%) fails.
    ok_stale, rep_stale = check_floors(passing_payload, waivers_p)
    assert ok_stale is False
    assert "stale waiver" in rep_stale

    # Stale waiver when repo has 0 required items (tp + fn == 0) also fails.
    zero_req_payload = _make_payload("repo-a", 1.0, req_count=0)
    ok_zero_req, rep_zero_req = check_floors(zero_req_payload, waivers_p)
    assert ok_zero_req is False
    assert "stale waiver" in rep_zero_req

    # Waiver for repo NOT in current run does not fail.
    ok_other, _ = check_floors(passing_payload, other_waivers_p)
    assert ok_other is True

    # CLI parity: compare.py --waivers and run.py --waivers (with and without --compare).
    base_p = tmp_path / "base.json"
    cand_p = tmp_path / "cand.json"
    out_p = tmp_path / "out.json"
    base_p.write_text(json.dumps(zero_payload), encoding="utf-8")
    cand_p.write_text(json.dumps(zero_payload), encoding="utf-8")
    assert (
        compare_main(
            [
                "--baseline",
                str(base_p),
                "--candidate",
                str(cand_p),
                "--waivers",
                str(other_waivers_p),
            ]
        )
        == 1
    )
    assert (
        compare_main(
            ["--baseline", str(base_p), "--candidate", str(cand_p), "--waivers", str(waivers_p)]
        )
        == 0
    )

    corpus_p = tmp_path / "corpus.toml"
    sha = "0123456789abcdef0123456789abcdef01234567"
    corpus_p.write_text(
        'schema_version = "2.1"\n'
        f'[[repos]]\nslug = "repo-a"\nrepo = "/tmp/a"\nsha = "{sha}"\n'
        'track = "core"\nsize_class = "small"\nlanguages = ["python"]\n'
        'framework_versions = {}\nlicense = "MIT"\n'
        f'[[repos]]\nslug = "repo-b"\nrepo = "/tmp/b"\nsha = "{sha}"\n'
        'track = "core"\nsize_class = "small"\nlanguages = ["python"]\n'
        'framework_versions = {}\nlicense = "MIT"\n',
        encoding="utf-8",
    )
    with patch("arch_indexer.bench.run.run_benchmark", return_value=zero_payload):
        assert (
            run_main(
                ["--corpus", str(corpus_p), "--out", str(out_p), "--waivers", str(other_waivers_p)]
            )
            == 1
        )
        assert (
            run_main(["--corpus", str(corpus_p), "--out", str(out_p), "--waivers", str(waivers_p)])
            == 0
        )
        assert (
            run_main(
                [
                    "--corpus",
                    str(corpus_p),
                    "--out",
                    str(out_p),
                    "--compare",
                    str(base_p),
                    "--waivers",
                    str(other_waivers_p),
                ]
            )
            == 1
        )
        # Without --waivers, run.py exits 0 when summary.failed == 0.
        assert run_main(["--corpus", str(corpus_p), "--out", str(out_p)]) == 0
        with pytest.raises(FileNotFoundError):
            run_main(
                [
                    "--corpus",
                    str(corpus_p),
                    "--out",
                    str(out_p),
                    "--waivers",
                    str(tmp_path / "nope.toml"),
                ]
            )


def test_waivers_validation_and_committed_file(tmp_path: Path) -> None:
    """Missing file, missing fields, unknown repo, and duplicates error; waivers.toml valid."""
    with pytest.raises(FileNotFoundError):
        load_waivers(tmp_path / "missing.toml")

    dup_p = tmp_path / "dup.toml"
    dup_p.write_text(
        '[[waivers]]\nrepo = "a"\ncategory = "login"\nreason = "r"\nremoved_by = "PR 6"\n'
        '[[waivers]]\nrepo = "a"\ncategory = "login"\nreason = "r2"\nremoved_by = "PR 7"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate waiver"):
        load_waivers(dup_p)

    bad_field_p = tmp_path / "bad.toml"
    bad_field_p.write_text(
        '[[waivers]]\nrepo = "a"\ncategory = "login"\nreason = "r"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="missing or empty 'removed_by'"):
        load_waivers(bad_field_p)

    unk_p = tmp_path / "unk.toml"
    unk_p.write_text(
        '[[waivers]]\nrepo = "nope"\ncategory = "login"\nreason = "r"\nremoved_by = "PR 6"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown repo"):
        load_waivers(unk_p, known_repos={"umami"})

    known = {e.slug for e in load_corpus(REPO_ROOT / "benchmarks" / "corpus.toml")}
    committed = load_waivers(REPO_ROOT / "benchmarks" / "waivers.toml", known_repos=known)
    assert len(committed) == 7
    assert all(w.category == "login" for w in committed)
