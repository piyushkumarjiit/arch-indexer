# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for ``arch_indexer.checks.pr_check``, ``[pr_check]`` config, and replay harness."""

from __future__ import annotations

import csv
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from arch_indexer.checks.pr_check import _merge_blast_radius, run_pr_check
from arch_indexer.core.rule_engine import load_rule_overrides


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path, files: dict[str, str], msg: str = "base") -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _commit_files(repo, files, msg)
    return repo


def _commit_files(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def test_head_must_match_worktree(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "def ok():\n    return 1\n"})
    _commit_files(repo, {"app.py": "def ok():\n    return 2\n"}, "second")
    with pytest.raises(ValueError, match="checked-out HEAD"):
        run_pr_check(repo, base="HEAD^1", head="HEAD^1")


def test_new_findings_all_8_categories(tmp_path: Path) -> None:
    secret_val = "AKIA" + "1234567890ABCDEF"
    repo = _init_repo(
        tmp_path,
        {
            ".arch-indexer.toml": '[arch.rules]\nforbid = ["mod:pkg_a -> mod:pkg_b"]\n',
            "pkg_a/__init__.py": "",
            "pkg_a/a.py": "def alpha():\n    return 1\n",
            "pkg_b/__init__.py": "",
            "pkg_b/b.py": "def beta():\n    return 2\n",
            "frontend/package.json": '{"name": "fe"}\n',
            "frontend/api.ts": "export function ping() { return fetch('/api/ok'); }\n",
            "backend/app.py": (
                "from fastapi import FastAPI, Security\n"
                "app = FastAPI()\n"
                "def auth():\n    return True\n"
                "def helper():\n    return 1\n"
                "@app.get('/api/ok', dependencies=[Security(auth)])\n"
                "def ok_ep():\n    return helper()\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "pkg_a/a.py": "from pkg_b.b import beta\ndef alpha():\n    return beta()\n",
            "cyc_x/__init__.py": "",
            "cyc_x/x.py": "from cyc_y.y import y_fn\ndef x_fn():\n    return y_fn()\n",
            "cyc_y/__init__.py": "",
            "cyc_y/y.py": "from cyc_x.x import x_fn\ndef y_fn():\n    return x_fn()\n",
            "dead_mod/__init__.py": "",
            "dead_mod/unused.py": "def never_called():\n    return 42\n",
            "frontend/api.ts": (
                "export function ping() { return fetch('/api/ok'); }\n"
                "export function missing() { return fetch('/api/ghost'); }\n"
            ),
            "backend/app.py": (
                "from fastapi import FastAPI, Security\n"
                "app = FastAPI()\n"
                f'KEY = "{secret_val}"\n'
                "def auth():\n    return True\n"
                "def helper():\n    return 1\n"
                "@app.get('/api/ok', dependencies=[Security(auth)])\n"
                "def ok_ep():\n    return helper()\n"
                "@app.post('/api/unsafe')\n"
                "def unsafe_ep():\n    pass\n"
            ),
        },
        "introduce all 8 categories",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    by_cat = {f["category"]: f for f in report["findings"]}
    expected_sev = {
        "NEW_UNPROTECTED_MUTATING_ROUTE": "high",
        "NEW_POTENTIAL_SECRET": "high",
        "NEW_FORBIDDEN_DEPENDENCY": "high",
        "NEW_DEPENDENCY_CYCLE": "medium",
        "NEW_DEAD_MODULE": "medium",
        "NEW_DEAD_FE_ROUTE": "medium",
        "NEW_UNWIRED_HANDLER": "low",
        "NEW_ORPHAN_ENTRYPOINT": "low",
    }
    assert set(expected_sev).issubset(by_cat)
    for cat, sev in expected_sev.items():
        finding = by_cat[cat]
        assert finding["severity"] == sev
        assert finding["in_diff"] is True
        assert len(finding["finding_id"]) == 12
        int(finding["finding_id"], 16)
    assert secret_val not in json.dumps(report)


def test_preexisting_and_line_shift_suppressed(tmp_path: Path) -> None:
    secret_val = "AKIA" + "9876543210FEDCBA"
    base_app = (
        "from fastapi import FastAPI, Depends\n"
        "app = FastAPI()\n"
        f'SECRET = "{secret_val}"\n'
        "def auth():\n    return True\n"
        "@app.get('/api/ok', dependencies=[Depends(auth)])\n"
        "def ok_ep():\n    return 1\n"
        "@app.post('/api/open')\n"
        "def open_ep():\n    return 2\n"
    )
    repo = _init_repo(tmp_path, {"app.py": base_app})
    shifted = ("# comment line\n" * 10) + base_app
    _commit_files(repo, {"app.py": shifted}, "shift lines")

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report["findings"] == []
    assert report["summary"]["preexisting_count"] >= 2


def test_sibling_flip_marks_untouched(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "app.py": (
                "from fastapi import FastAPI, Security\n"
                "app = FastAPI()\n"
                "def auth():\n    return True\n"
                "@app.post('/api/one')\n"
                "def one():\n    return 1\n"
                "@app.post('/api/two')\n"
                "def two():\n    return 2\n"
            )
        },
    )
    _commit_files(
        repo,
        {
            "app.py": (
                "from fastapi import FastAPI, Security\n"
                "app = FastAPI()\n"
                "def auth():\n    return True\n"
                "@app.post('/api/one', dependencies=[Security(auth)])\n"
                "def one():\n    return 1\n"
                "@app.post('/api/two')\n"
                "def two():\n    return 2\n"
            )
        },
        "protect route one",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    unprot = [f for f in report["findings"] if f["category"] == "NEW_UNPROTECTED_MUTATING_ROUTE"]
    assert len(unprot) == 1
    assert unprot[0]["details"]["route"] == "/api/two"
    assert unprot[0]["in_diff"] is False
    assert report["summary"]["untouched_count"] >= 1
    assert report["summary"]["new_high"] == 0


def test_cycle_shrink_not_new(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "m_a/__init__.py": "",
            "m_a/a.py": "from m_b.b import b_fn\ndef a_fn():\n    return b_fn()\n",
            "m_b/__init__.py": "",
            "m_b/b.py": "from m_c.c import c_fn\ndef b_fn():\n    return c_fn()\n",
            "m_c/__init__.py": "",
            "m_c/c.py": "from m_a.a import a_fn\ndef c_fn():\n    return a_fn()\n",
        },
    )
    _commit_files(
        repo,
        {
            "m_b/b.py": "from m_a.a import a_fn\ndef b_fn():\n    return a_fn()\n",
            "m_c/c.py": "def c_fn():\n    return 1\n",
        },
        "shrink cycle to a-b",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    cycles = [f for f in report["findings"] if f["category"] == "NEW_DEPENDENCY_CYCLE"]
    assert cycles == []


def test_cycle_expansion_records_expanded_from(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "m_a/__init__.py": "",
            "m_a/a.py": "from m_b.b import b_fn\ndef a_fn():\n    return b_fn()\n",
            "m_b/__init__.py": "",
            "m_b/b.py": "from m_a.a import a_fn\ndef b_fn():\n    return a_fn()\n",
            "m_c/__init__.py": "",
            "m_c/c.py": "def c_fn():\n    return 1\n",
        },
    )
    _commit_files(
        repo,
        {
            "m_b/b.py": "from m_c.c import c_fn\ndef b_fn():\n    return c_fn()\n",
            "m_c/c.py": "from m_a.a import a_fn\ndef c_fn():\n    return a_fn()\n",
        },
        "expand cycle to a-b-c",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    cycles = [f for f in report["findings"] if f["category"] == "NEW_DEPENDENCY_CYCLE"]
    assert len(cycles) == 1
    assert cycles[0]["details"]["expanded_from"] == ["mod:m_a", "mod:m_b"]


def test_file_rename_no_new_findings(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "routes_old.py": (
                "from fastapi import FastAPI, Depends\n"
                "app = FastAPI()\n"
                "def auth():\n    return True\n"
                "@app.get('/api/ok', dependencies=[Depends(auth)])\n"
                "def ok_ep():\n    return 1\n"
                "@app.post('/api/open')\n"
                "def open_ep():\n    return 2\n"
            )
        },
    )
    _git(repo, "mv", "routes_old.py", "routes_new.py")
    _git(repo, "commit", "-m", "rename routes file")

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report["findings"] == []
    assert report["delta"]["renamed_files"] == 1
    assert report["blast_radius"]["seeds_count"] <= 4


def test_no_code_changes_short_circuit(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "def ok():\n    return 1\n", "README.md": "hi\n"})
    _commit_files(repo, {"README.md": "hi again\n"}, "docs only")

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report["status"] == "no_code_changes"
    assert report["findings"] == []
    assert "base_index" not in report["timing_sec"]


def test_config_change_disables_short_circuit(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "pkg_a/__init__.py": "",
            "pkg_a/a.py": "from pkg_b.b import b_fn\ndef a_fn():\n    return b_fn()\n",
            "pkg_b/__init__.py": "",
            "pkg_b/b.py": "def b_fn():\n    return 1\n",
        },
    )
    _commit_files(
        repo,
        {".arch-indexer.toml": '[arch.rules]\nforbid = ["mod:pkg_a -> mod:pkg_b"]\n'},
        "add forbid rule",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report["status"] == "ok"
    assert any(f["category"] == "NEW_FORBIDDEN_DEPENDENCY" for f in report["findings"])


def test_toml_pr_check_suppressions(tmp_path: Path) -> None:
    secret_val = "AKIA" + "5555666677778888"
    repo = _init_repo(
        tmp_path,
        {
            "base.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/ok')\n"
                "def ok():\n    return 1\n"
            )
        },
    )
    _commit_files(
        repo,
        {
            "scripts/gen.py": f'TOKEN = "{secret_val}"\n',
            "dead_mod/__init__.py": "",
            "dead_mod/unused.py": "def unused():\n    return 1\n",
            "base.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/ok')\n"
                "def ok():\n    return 1\n"
                "@app.get('/orphan')\n"
                "def orphan():\n    pass\n"
            ),
        },
        "add findings to suppress",
    )
    probe = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    dead_id = next(f["finding_id"] for f in probe["findings"] if f["category"] == "NEW_DEAD_MODULE")

    _commit_files(
        repo,
        {
            ".arch-indexer.toml": (
                "[pr_check]\n"
                'ignore_categories = ["NEW_ORPHAN_ENTRYPOINT"]\n'
                'ignore_paths = ["scripts/**"]\n'
                f'ignore_finding_ids = ["{dead_id}"]\n'
            )
        },
        "add suppressions",
    )
    cfg = load_rule_overrides(repo)
    assert cfg.pr_check_options.ignore_categories == ("NEW_ORPHAN_ENTRYPOINT",)

    report = run_pr_check(repo, base="HEAD~2", head="HEAD", offline=True)
    by_cat = {f["category"]: f for f in report["findings"]}
    by_id = {f["finding_id"]: f for f in report["findings"]}
    assert by_cat["NEW_ORPHAN_ENTRYPOINT"]["suppressed"] is True
    assert by_cat["NEW_ORPHAN_ENTRYPOINT"]["suppression_reason"] == "category"
    assert by_cat["NEW_POTENTIAL_SECRET"]["suppressed"] is True
    assert by_cat["NEW_POTENTIAL_SECRET"]["suppression_reason"] == "path"
    assert by_id[dead_id]["suppressed"] is True
    assert by_id[dead_id]["suppression_reason"] == "finding_id"
    assert report["summary"]["suppressed_count"] >= 3


def test_deleted_symbol_blast_radius_uses_base_db(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "helper.py": "def compute():\n    return 42\n",
            "api.py": (
                "from fastapi import FastAPI\n"
                "from helper import compute\n"
                "app = FastAPI()\n"
                "@app.get('/items')\n"
                "def get_items():\n    return compute()\n"
            ),
        },
    )
    _commit_files(repo, {"helper.py": "def other():\n    return 0\n"}, "delete compute")

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    routes = [ep["route_or_trigger"] for ep in report["blast_radius"]["impacted_entrypoints"]]
    assert "/items" in routes


def test_replay_harness_writes_outputs(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"app.py": "def a():\n    return 1\n"})
    _commit_files(repo, {"app.py": "def a():\n    return 2\n"}, "c2")
    _commit_files(repo, {"README.md": "docs\n"}, "c3")
    out_dir = tmp_path / "replay-out"

    proc = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "scripts" / "replay-pr-check.py"),
            str(repo),
            "--last",
            "2",
            "--out",
            str(out_dir),
            "--offline",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    summary = json.loads((out_dir / "replay-summary.json").read_text(encoding="utf-8"))
    assert summary["commits_evaluated"] == 2
    assert (out_dir / "replay-summary.md").is_file()
    with (out_dir / "labels-template.csv").open(encoding="utf-8") as fh:
        header = next(csv.reader(fh))
    assert header == [
        "commit",
        "finding_id",
        "category",
        "severity",
        "in_diff",
        "file",
        "line",
        "label",
        "reason",
    ]


def test_replay_harness_neutralises_csv_formula_injection(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parents[1] / "scripts" / "replay-pr-check.py"
    spec = importlib.util.spec_from_file_location("replay_pr_check", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    out_csv = tmp_path / "labels-template.csv"
    header = ["commit", "title", "plus", "minus", "at", "tab", "cr", "line"]
    title = '=HYPERLINK("https://example.com","click")'
    mod._write_labels_csv(
        out_csv,
        header,
        [["abc1234", title, "+1+1", "-2-2", "@SUM(A1)", "\tcmd", "\rcmd", 42]],
    )

    with out_csv.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == header
    assert rows[1] == [
        "abc1234",
        f"'{title}",
        "'+1+1",
        "'-2-2",
        "'@SUM(A1)",
        "'\tcmd",
        "'\rcmd",
        "42",
    ]


def test_merge_blast_radius_extracts_boundary_ids(tmp_path: Path) -> None:
    merged = _merge_blast_radius(
        {
            "seeds": ["app.save"],
            "truncated": False,
            "impacted_entrypoints": [],
            "impacted_modules": ["mod:app"],
            "impacted_boundaries": [
                {"id": "ds:postgres", "kind": "datastore", "name": "postgres"},
                {"id": "ext:stripe", "kind": "external", "name": "stripe"},
            ],
        },
        {
            "seeds": ["app.old_save"],
            "truncated": False,
            "impacted_entrypoints": [],
            "impacted_modules": ["mod:app"],
            "impacted_boundaries": [
                {"id": "ds:postgres", "kind": "datastore", "name": "postgres"},
                {"id": "sidecar:redis", "kind": "sidecar", "name": "redis"},
            ],
        },
    )
    assert merged["impacted_boundaries"] == ["ds:postgres", "ext:stripe", "sidecar:redis"]

    repo = _init_repo(
        tmp_path,
        {
            "app.py": (
                "import sqlite3\n"
                "def read_data():\n"
                "    conn = sqlite3.connect('app.db')\n"
                "    return conn.execute('SELECT 1').fetchall()\n"
            )
        },
    )
    _commit_files(
        repo,
        {
            "app.py": (
                "import sqlite3\n"
                "def read_data():\n"
                "    conn = sqlite3.connect('app.db')\n"
                "    return conn.execute('SELECT 2').fetchall()\n"
            )
        },
        "modify sqlite query",
    )
    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report["status"] == "ok"
    assert all(isinstance(b, str) for b in report["blast_radius"]["impacted_boundaries"])


def test_glob_suppressions_segment_aware(tmp_path: Path) -> None:
    secret_a = "AKIA" + "1111222233334444"
    secret_b = "AKIA" + "2222333344445555"
    secret_c = "AKIA" + "3333444455556666"
    repo = _init_repo(
        tmp_path,
        {
            ".arch-indexer.toml": (
                "[pr_check]\n"
                'ignore_paths = ["scripts", "**/fixtures/**", "tools/**/*.py", "dead_mod/**"]\n'
            ),
            "app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/ok')\n"
                "def ok():\n    return 1\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "scripts/gen.py": f'TOKEN = "{secret_a}"\n',
            "fixtures/a.py": f'TOKEN = "{secret_b}"\n',
            "tools/gen.py": f'TOKEN = "{secret_c}"\n',
            "dead_mod/__init__.py": "",
            "dead_mod/unused.py": "def unused():\n    return 1\n",
        },
        "add findings under excluded paths",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    by_file = {f["file"]: f for f in report["findings"]}
    for path in ("scripts/gen.py", "fixtures/a.py", "tools/gen.py", "dead_mod"):
        assert path in by_file
        assert by_file[path]["suppressed"] is True
        assert by_file[path]["suppression_reason"] == "path"


def test_diff_header_ignores_added_triple_plus_in_hunk(tmp_path: Path) -> None:
    secret_val = "AKIA" + "777788889999AAAA"
    filler = "\n".join(f"LINE_{i} = {i}" for i in range(1, 15))
    repo = _init_repo(
        tmp_path,
        {
            "app.py": f'DOC = """\nhello\n"""\n{filler}\nEND = 1\n',
        },
    )
    _commit_files(
        repo,
        {
            "app.py": (
                f'DOC = """\nhello\n++ counter\n"""\n{filler}\nEND = 1\nSECRET = "{secret_val}"\n'
            ),
        },
        "add ++ line and secret in later hunk",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    secrets = [f for f in report["findings"] if f["category"] == "NEW_POTENTIAL_SECRET"]
    assert len(secrets) == 1
    assert secrets[0]["in_diff"] is True


def test_rust_files_do_not_short_circuit(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
            "src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        },
    )
    _commit_files(
        repo,
        {"src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n"},
        "update rust source",
    )
    report_rs = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report_rs["status"] == "ok"

    _commit_files(
        repo,
        {"Cargo.toml": '[package]\nname = "demo"\nversion = "0.2.0"\n'},
        "bump cargo version",
    )
    report_toml = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert report_toml["status"] == "ok"


def test_mixed_symbol_and_symbolless_file_blast_radius(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "package.json": '{"name": "demo"}\n',
            "helper.py": "def helper():\n    return 1\n",
            "routes.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "app.get('/health', (req, res) => res.send('ok'));\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "helper.py": "def helper():\n    return 2\n",
            "routes.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "app.get('/health', (req, res) => res.send('healthy'));\n"
            ),
        },
        "modify symbol file and symbol-less route file",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    routes = [ep["route_or_trigger"] for ep in report["blast_radius"]["impacted_entrypoints"]]
    assert "/health" in routes
