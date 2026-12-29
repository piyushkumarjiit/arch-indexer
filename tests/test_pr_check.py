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


def test_guard_only_edit_triggers_route_lost_auth_and_fails_high(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "deps.py": (
                "from fastapi import Depends\n"
                "from fastapi.security import HTTPBearer\n"
                "bearer = HTTPBearer()\n"
                "def require_user(creds=Depends(bearer)):\n"
                "    return creds\n"
            ),
            "routes.py": (
                "from fastapi import Depends, FastAPI\n"
                "from deps import require_user\n"
                "app = FastAPI()\n"
                "@app.get('/api/secret', dependencies=[Depends(require_user)])\n"
                "def read_secret():\n"
                "    return {'secret': 42}\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "deps.py": ("def require_user():\n    return {'sub': 'anon'}\n"),
        },
        "weaken shared guard in deps.py only",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True, fail_on="high")
    lost = [f for f in report["findings"] if f["category"] == "ROUTE_LOST_AUTH"]
    assert len(lost) == 1
    assert lost[0]["severity"] == "high"
    assert lost[0]["in_diff"] is True
    assert lost[0]["details"]["route"] == "/api/secret"
    assert report["summary"]["passed"] is False


def test_protected_to_not_determined_emits_auth_unproven_only(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "deps.py": (
                "from fastapi import Depends\n"
                "from fastapi.security import HTTPBearer\n"
                "bearer = HTTPBearer()\n"
                "def require_user(creds=Depends(bearer)):\n"
                "    return creds\n"
            ),
            "routes.py": (
                "from fastapi import Depends, FastAPI\n"
                "from deps import require_user\n"
                "app = FastAPI()\n"
                "@app.delete('/api/items/{item_id}', dependencies=[Depends(require_user)])\n"
                "def delete_item(item_id: int):\n"
                "    return {'deleted': item_id}\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "routes.py": (
                "from fastapi import Depends, FastAPI\n"
                "def build_guard():\n"
                "    return lambda: True\n"
                "app = FastAPI()\n"
                "@app.delete('/api/items/{item_id}', dependencies=[Depends(build_guard())])\n"
                "def delete_item(item_id: int):\n"
                "    return {'deleted': item_id}\n"
            ),
        },
        "switch to dynamic guard",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True, fail_on="high")
    assert [f for f in report["findings"] if f["category"] == "ROUTE_LOST_AUTH"] == []
    unproven = [f for f in report["findings"] if f["category"] == "ROUTE_AUTH_UNPROVEN"]
    assert len(unproven) == 1
    assert unproven[0]["severity"] == "low"
    assert unproven[0]["in_diff"] is True
    assert "could not prove login on head" in unproven[0]["message"]
    assert "lost" not in unproven[0]["message"].lower()
    assert report["summary"]["passed"] is True


def test_route_rename_and_prefix_change_no_false_alarms(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "deps.py": (
                "from fastapi import Depends\n"
                "from fastapi.security import HTTPBearer\n"
                "bearer = HTTPBearer()\n"
                "def require_user(creds=Depends(bearer)):\n"
                "    return creds\n"
            ),
            "routes_old.py": (
                "from fastapi import Depends, FastAPI\n"
                "from deps import require_user\n"
                "app = FastAPI()\n"
                "@app.get('/api/v1/items', dependencies=[Depends(require_user)])\n"
                "def old_items():\n"
                "    return []\n"
            ),
            "orders.py": (
                "from fastapi import Depends, FastAPI\n"
                "from deps import require_user\n"
                "app = FastAPI()\n"
                "@app.get('/api/v1/orders', dependencies=[Depends(require_user)])\n"
                "def list_orders():\n"
                "    return []\n"
            ),
        },
    )
    _git(repo, "mv", "routes_old.py", "routes_new.py")
    _commit_files(
        repo,
        {
            "routes_new.py": (
                "from fastapi import Depends, FastAPI\n"
                "from deps import require_user\n"
                "app = FastAPI()\n"
                "@app.get('/api/v1/items', dependencies=[Depends(require_user)])\n"
                "def new_items():\n"
                "    return []\n"
            ),
            "orders.py": (
                "from fastapi import Depends, FastAPI\n"
                "from deps import require_user\n"
                "app = FastAPI()\n"
                "@app.get('/api/v2/orders', dependencies=[Depends(require_user)])\n"
                "def list_orders():\n"
                "    return []\n"
            ),
        },
        "rename route file, handler, and url prefix",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    login_cats = {"ROUTE_LOST_AUTH", "NEW_OPEN_ROUTE", "ROUTE_AUTH_UNPROVEN"}
    assert [f for f in report["findings"] if f["category"] in login_cats] == []


def test_new_open_route_without_protected_siblings_skips_allowlist_and_infra(
    tmp_path: Path,
) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/api/ping')\n"
                "def ping():\n"
                "    return {'ok': True}\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "private.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.post('/api/v1/private/users/')\n"
                "def create_private_user():\n"
                "    return {'created': True}\n"
                "@app.post('/login')\n"
                "def login():\n"
                "    return {'token': 'ok'}\n"
                "@app.get('/health')\n"
                "def health():\n"
                "    return {'status': 'ok'}\n"
            ),
        },
        "add private open route plus login and health",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    open_routes = [f for f in report["findings"] if f["category"] == "NEW_OPEN_ROUTE"]
    assert len(open_routes) == 1
    assert open_routes[0]["severity"] == "medium"
    assert open_routes[0]["in_diff"] is True
    assert open_routes[0]["details"]["route"] == "/api/v1/private/users/"


def test_duplicate_route_across_two_apps_pairs_by_file_and_ambiguous_never_loses_auth(
    tmp_path: Path,
) -> None:
    from arch_indexer.checks.pr_check import _compare_route_auth

    base_routes = [
        {
            "file_path": "app_a/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_a.routes.get_items",
            "name": "get_items",
            "line": 10,
            "auth_status": "protected",
        },
        {
            "file_path": "app_b/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_b.routes.get_items",
            "name": "get_items",
            "line": 10,
            "auth_status": "protected",
        },
    ]
    head_routes_clear = [
        {
            "file_path": "app_a/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_a.routes.get_items",
            "name": "get_items",
            "line": 10,
            "auth_status": "protected",
        },
        {
            "file_path": "app_b/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_b.routes.get_items",
            "name": "get_items",
            "line": 10,
            "auth_status": "public",
        },
    ]
    findings_clear = _compare_route_auth(
        base_routes,
        head_routes_clear,
        base_allow_anon=set(),
        head_allow_anon=set(),
        rename_map={},
        changed_files={"app_b/routes.py"},
        changed_lines={"app_b/routes.py": {10}},
        changed_symbols={"app_b.routes.get_items"},
    )
    assert [f["category"] for f in findings_clear] == ["ROUTE_LOST_AUTH"]
    assert findings_clear[0]["file"] == "app_b/routes.py"

    # Ambiguous case: both file and handler changed so pairing is uncertain.
    head_routes_ambiguous = [
        {
            "file_path": "app_c/views.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_c.views.list_a",
            "name": "list_a",
            "line": 5,
            "auth_status": "public",
        },
    ]
    findings_ambig = _compare_route_auth(
        base_routes,
        head_routes_ambiguous,
        base_allow_anon=set(),
        head_allow_anon=set(),
        rename_map={},
        changed_files={"app_c/views.py"},
        changed_lines={"app_c/views.py": {5}},
        changed_symbols={"app_c.views.list_a"},
    )
    assert [f["category"] for f in findings_ambig] == ["ROUTE_AUTH_UNPROVEN"]
    assert "lost" not in findings_ambig[0]["message"].lower()


def test_partial_confidence_route_pairs_by_file_and_handler_never_address_alone() -> None:
    from arch_indexer.checks.pr_check import _compare_route_auth

    base_routes = [
        {
            "file_path": "app_a/routes.py",
            "method": "POST",
            "route_or_trigger": "/api/*",
            "symbol_fqname": "app_a.routes.handle",
            "name": "handle",
            "line": 12,
            "confidence": "partial",
            "auth_status": "protected",
        },
    ]
    head_routes = [
        {
            "file_path": "app_b/routes.py",
            "method": "POST",
            "route_or_trigger": "/api/*",
            "symbol_fqname": "app_b.routes.other",
            "name": "other",
            "line": 8,
            "confidence": "partial",
            "auth_status": "public",
        },
    ]
    findings = _compare_route_auth(
        base_routes,
        head_routes,
        base_allow_anon=set(),
        head_allow_anon=set(),
        rename_map={},
        changed_files={"app_b/routes.py"},
        changed_lines={"app_b/routes.py": {8}},
        changed_symbols={"app_b.routes.other"},
    )
    assert [f["category"] for f in findings] == ["NEW_OPEN_ROUTE"]


def test_base_index_without_login_facts_skips_login_comparison(tmp_path: Path) -> None:
    import sqlite3

    from arch_indexer.checks.pr_check import _has_login_facts

    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE entrypoints (id INTEGER PRIMARY KEY, kind TEXT, name TEXT, "
        "method TEXT, route_or_trigger TEXT, file_path TEXT, line INTEGER)"
    )
    assert _has_login_facts(conn, []) is False


def test_new_data_store_and_external_call_repo_level(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "db.py": (
                "import sqlite3\n"
                "def get_conn():\n"
                "    return sqlite3.connect('app.db')\n"
                "def query_users():\n"
                "    return get_conn().execute('SELECT 1').fetchall()\n"
            ),
        },
    )
    _commit_files(
        repo,
        {
            "db.py": (
                "import sqlite3\n"
                "import redis\n"
                "import stripe\n"
                "def get_conn():\n"
                "    return sqlite3.connect('app.db')\n"
                "def query_users():\n"
                "    return get_conn().execute('SELECT 1').fetchall()\n"
                "def query_items():\n"
                "    return get_conn().execute('SELECT 2').fetchall()\n"
                "def cache_get(k):\n"
                "    return redis.Redis().get(k)\n"
                "def charge():\n"
                "    return stripe.Charge.create(amount=100)\n"
            ),
        },
        "add second sqlite query plus new redis and stripe",
    )

    report = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True, fail_on="high")
    new_ds = [f for f in report["findings"] if f["category"] == "NEW_DATA_STORE"]
    new_ext = [f for f in report["findings"] if f["category"] == "NEW_EXTERNAL_CALL"]
    assert any(f["details"]["boundary_id"] == "ds:redis" for f in new_ds)
    assert not any(f["details"]["boundary_id"] == "ds:sqlite" for f in new_ds)
    assert any(f["details"]["boundary_id"] == "ext:stripe" for f in new_ext)
    assert all(f["severity"] == "low" and f["in_diff"] is True for f in new_ds + new_ext)
    assert report["summary"]["passed"] is True


def test_ambiguous_pairing_emits_unproven_for_not_determined_head() -> None:
    from arch_indexer.checks.pr_check import _compare_route_auth

    base_routes = [
        {
            "file_path": "app_a/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_a.routes.get_items",
            "name": "get_items",
            "line": 10,
            "auth_status": "protected",
        },
        {
            "file_path": "app_b/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_b.routes.get_items",
            "name": "get_items",
            "line": 10,
            "auth_status": "protected",
        },
    ]
    head_routes = [
        {
            "file_path": "app_c/views.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_c.views.list_items",
            "name": "list_items",
            "line": 5,
            "auth_status": "not_determined",
        },
    ]
    findings = _compare_route_auth(
        base_routes,
        head_routes,
        base_allow_anon=set(),
        head_allow_anon=set(),
        rename_map={},
        changed_files={"app_c/views.py"},
        changed_lines={"app_c/views.py": {5}},
        changed_symbols={"app_c.views.list_items"},
    )
    assert [f["category"] for f in findings] == ["ROUTE_AUTH_UNPROVEN"]
    assert findings[0]["details"]["head_status"] == "not_determined"


def test_ambiguous_tier1_does_not_block_tier2_pairing() -> None:
    from arch_indexer.checks.pr_check import _compare_route_auth

    base_routes = [
        {
            "file_path": "app_a/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_a.routes.list_a",
            "name": "list_a",
            "line": 10,
            "auth_status": "protected",
        },
        {
            "file_path": "app_b/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_b.routes.list_b",
            "name": "list_b",
            "line": 10,
            "auth_status": "protected",
        },
    ]
    head_routes = [
        {
            "file_path": "app_a/routes.py",
            "method": "GET",
            "route_or_trigger": "/v2/items",
            "symbol_fqname": "app_a.routes.list_a",
            "name": "list_a",
            "line": 10,
            "auth_status": "public",
        },
        {
            "file_path": "app_c/routes.py",
            "method": "GET",
            "route_or_trigger": "/items",
            "symbol_fqname": "app_c.routes.list_c",
            "name": "list_c",
            "line": 10,
            "auth_status": "protected",
        },
    ]
    findings = _compare_route_auth(
        base_routes,
        head_routes,
        base_allow_anon=set(),
        head_allow_anon=set(),
        rename_map={},
        changed_files={"app_a/routes.py", "app_c/routes.py"},
        changed_lines={"app_a/routes.py": {10}, "app_c/routes.py": {10}},
        changed_symbols={"app_a.routes.list_a", "app_c.routes.list_c"},
    )
    assert [f["category"] for f in findings] == ["ROUTE_LOST_AUTH"]
    assert findings[0]["file"] == "app_a/routes.py"
    assert findings[0]["details"]["route"] == "/v2/items"

    # Also verify no false NEW_OPEN_ROUTE when app_a was already public in base.
    base_routes_public = [{**base_routes[0], "auth_status": "public"}, base_routes[1]]
    findings_public = _compare_route_auth(
        base_routes_public,
        head_routes,
        base_allow_anon=set(),
        head_allow_anon=set(),
        rename_map={},
        changed_files={"app_a/routes.py", "app_c/routes.py"},
        changed_lines={"app_a/routes.py": {10}, "app_c/routes.py": {10}},
        changed_symbols={"app_a.routes.list_a", "app_c.routes.list_c"},
    )
    assert findings_public == []


def test_sensitive_paths_changed_reached_rename_and_unconfigured(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "shared/util.py": "def helper():\n    return 1\n",
            "auth/login.py": (
                "from shared.util import helper\ndef do_login():\n    return helper()\n"
            ),
            "auth/legacy.py": "def old_auth():\n    return True\n",
            "other/ok.py": "def ok():\n    return 2\n",
        },
    )
    _commit_files(repo, {"other/ok.py": "def ok():\n    return 3\n"}, "unconfigured edit")
    unconfigured = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert unconfigured["sensitive_areas"] == []

    # Configure sensitive_paths including a glob that matches no files today.
    _commit_files(
        repo,
        {
            ".arch-indexer.toml": ('[pr_check]\nsensitive_paths = ["auth/**", "nonexistent/**"]\n'),
            "shared/util.py": "def helper():\n    return 99\n",
        },
        "reach auth via shared util",
    )
    reached = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True, fail_on="all")
    assert reached["sensitive_areas"] == ["auth/** (reached)"]
    assert reached["summary"]["passed"] is True

    # Directly change a file in auth/ -> changed (not reached).
    _commit_files(
        repo,
        {
            "auth/login.py": (
                "from shared.util import helper\ndef do_login():\n    return helper() + 1\n"
            )
        },
        "edit auth directly",
    )
    changed = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True, fail_on="all")
    assert changed["sensitive_areas"] == ["auth/** (changed)"]
    assert changed["summary"]["passed"] is True

    # Rename a file out of auth/ -> old path still counts as changed.
    _git(repo, "mv", "auth/legacy.py", "other/legacy.py")
    _git(repo, "commit", "-m", "move file out of auth")
    moved_out = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert moved_out["sensitive_areas"] == ["auth/** (changed)"]


def test_sensitive_parts_and_config_validation(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            ".arch-indexer.toml": (
                '[parts.auth]\npaths = ["auth/**"]\n[pr_check]\nsensitive_parts = ["auth"]\n'
            ),
            "shared/__init__.py": "",
            "shared/util.py": "def helper():\n    return 1\n",
            "auth/__init__.py": "",
            "auth/login.py": (
                "from shared.util import helper\ndef do_login():\n    return helper()\n"
            ),
        },
    )
    _commit_files(repo, {"shared/util.py": "def helper():\n    return 2\n"}, "reach auth part")
    reached = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert reached["sensitive_areas"] == ["auth (reached)"]

    _commit_files(
        repo,
        {
            "auth/login.py": (
                "from shared.util import helper\ndef do_login():\n    return helper() + 1\n"
            )
        },
        "change auth part",
    )
    changed = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert changed["sensitive_areas"] == ["auth (changed)"]

    # Unknown part name raises ValueError.
    _commit_files(
        repo,
        {
            ".arch-indexer.toml": (
                '[parts.auth]\npaths = ["auth/**"]\n'
                '[pr_check]\nsensitive_parts = ["does_not_exist"]\n'
            ),
            "shared/util.py": "def helper():\n    return 3\n",
        },
        "unknown sensitive part",
    )
    with pytest.raises(ValueError, match="does_not_exist"):
        run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)

    # Wrong TOML types raise ValueError.
    bad_repo = tmp_path / "bad_cfg"
    bad_repo.mkdir()
    (bad_repo / ".arch-indexer.toml").write_text(
        '[pr_check]\nsensitive_paths = "auth/**"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="sensitive_paths"):
        load_rule_overrides(bad_repo)
    (bad_repo / ".arch-indexer.toml").write_text(
        "[pr_check]\nsensitive_parts = [123]\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="sensitive_parts"):
        load_rule_overrides(bad_repo)


def test_sensitive_parts_slugified_override_and_overview_name(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            ".arch-indexer.toml": (
                '[parts."Auth_Service"]\npaths = ["auth/**"]\n'
                '[pr_check]\nsensitive_parts = ["Auth_Service"]\n'
            ),
            "auth/__init__.py": "",
            "auth/login.py": "def do_login():\n    return 1\n",
            "docs/arch/overview.json": json.dumps(
                {
                    "parts": [
                        {
                            "id": "part:auth-service",
                            "name": "Auth Service",
                            "group_ids": ["mod:auth"],
                        }
                    ],
                    "groups": [{"id": "mod:auth", "part_id": "part:auth-service"}],
                }
            ),
        },
    )
    _commit_files(
        repo,
        {"auth/login.py": "def do_login():\n    return 2\n"},
        "edit auth_service",
    )
    res = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert res["sensitive_areas"] == ["Auth_Service (changed)"]

    _commit_files(
        repo,
        {
            ".arch-indexer.toml": (
                '[parts."Auth_Service"]\npaths = ["auth/**"]\n'
                '[pr_check]\nsensitive_parts = ["Auth Service"]\n'
            ),
            "auth/login.py": "def do_login():\n    return 3\n",
        },
        "match by overview part name",
    )
    res_name = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert res_name["sensitive_areas"] == ["Auth Service (changed)"]


def test_sensitive_paths_on_no_code_changes_pr(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            ".arch-indexer.toml": '[pr_check]\nsensitive_paths = ["certs/**"]\n',
            "certs/server.pem": "CERT-V1\n",
            "app.py": "def main():\n    return 1\n",
        },
    )
    _commit_files(repo, {"certs/server.pem": "CERT-V2\n"}, "rotate cert only")
    res = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert res["status"] == "no_code_changes"
    assert res["sensitive_areas"] == ["certs/** (changed)"]

    (repo / "notes").mkdir()
    _git(repo, "mv", "certs/server.pem", "notes/server.pem")
    _git(repo, "commit", "-m", "move cert out")
    moved = run_pr_check(repo, base="HEAD^1", head="HEAD", offline=True)
    assert moved["status"] == "no_code_changes"
    assert moved["sensitive_areas"] == ["certs/** (changed)"]
