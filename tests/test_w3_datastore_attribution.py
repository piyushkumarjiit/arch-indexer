# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for W3-3: stdlib filesystem and embedded SQLite datastore attribution."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.boundaries import _collect_boundaries, _repository_stores
from arch_indexer.core.graph_rules import classify_token


def test_stdlib_filesystem_and_sqlite_rules() -> None:
    assert classify_token("bun:sqlite", ecosystem="npm") == (
        "datastore",
        "sql",
        "sqlite",
        "SQLite",
    )
    assert classify_token("node:fs/promises", ecosystem="npm") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("Bun.write", ecosystem="npm") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("rusqlite.Connection.open", ecosystem="cargo") == (
        "datastore",
        "sql",
        "sqlite",
        "SQLite",
    )
    assert classify_token("std.fs.read_to_string", ecosystem="cargo") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("github.com/pocketbase/pocketbase.NewWithConfig", ecosystem="go") == (
        "datastore",
        "sql",
        "sqlite",
        "SQLite (PocketBase)",
    )
    assert classify_token("os.ReadFile", ecosystem="go") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("os.WriteFile", ecosystem="go") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("net/http.Dir", ecosystem="go") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("os.Remove", ecosystem="go") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("os.RemoveAll", ecosystem="go") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("Bun.file", ecosystem="npm") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("Bun.Archive.write", ecosystem="npm") == (
        "datastore",
        "filesystem",
        "filesystem",
        "Filesystem storage",
    )
    assert classify_token("os.LookupEnv", ecosystem="go") is None
    assert classify_token("os.Getenv", ecosystem="pypi") is None
    assert classify_token("todos.remove", ecosystem="pypi") is None
    assert classify_token("infos.replace", ecosystem="pypi") is None
    assert classify_token("repos.Create", ecosystem="go") is None
    assert classify_token("repos.Remove", ecosystem="go") is None
    assert classify_token("acme/net/http.Dir", ecosystem="go") is None
    assert classify_token("my_std.fs.read_to_string", ecosystem="cargo") is None
    assert classify_token("my_tokio.fs.read_to_string", ecosystem="cargo") is None
    assert classify_token("bun", ecosystem="npm") is None
    assert classify_token("Bun.serve", ecosystem="npm") is None
    assert classify_token("Bun.password.hash", ecosystem="npm") is None


def test_collect_boundaries_stdlib_fs_globals_and_imports() -> None:
    symbols_by_file = {
        "src/upload.ts": [
            {
                "fqname": "src.upload.handleUpload",
                "kind": "function",
                "start_line": 1,
                "end_line": 20,
            },
        ],
        "src/deleteJob.ts": [
            {
                "fqname": "src.deleteJob.removeJob",
                "kind": "function",
                "start_line": 1,
                "end_line": 20,
            },
        ],
        "app/main.py": [
            {
                "fqname": "app.main.upload_cookies",
                "kind": "function",
                "start_line": 1,
                "end_line": 20,
            },
        ],
        "app/cfg.py": [
            {"fqname": "app.cfg.save_cfg", "kind": "function", "start_line": 1, "end_line": 20},
        ],
        "internal/config.go": [
            {"fqname": "internal.LoadConfig", "kind": "function", "start_line": 1, "end_line": 20},
        ],
    }
    ref_rows = [
        {
            "symbol_fqname": "Bun.write",
            "file_path": "src/upload.ts",
            "line": 10,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "rmSync",
            "file_path": "src/deleteJob.ts",
            "line": 12,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "open",
            "file_path": "app/main.py",
            "line": 8,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "p.write_text",
            "file_path": "app/cfg.py",
            "line": 9,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "os.ReadFile",
            "file_path": "internal/config.go",
            "line": 14,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "os.LookupEnv",
            "file_path": "internal/config.go",
            "line": 15,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
    ]
    unresolved_rows = [
        {
            "raw_symbol": "node:fs",
            "file_path": "src/deleteJob.ts",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
        {
            "raw_symbol": "pathlib.Path",
            "file_path": "app/cfg.py",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
        {
            "raw_symbol": "os",
            "file_path": "internal/config.go",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
    ]
    eco_by_file = {
        "src/upload.ts": "npm",
        "src/deleteJob.ts": "npm",
        "app/main.py": "pypi",
        "app/cfg.py": "pypi",
        "internal/config.go": "go",
    }
    boundaries, candidates = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        {},
        eco_by_file=eco_by_file,
    )
    assert "ds:filesystem" in boundaries
    sources = {(c["source_fqname"], c["target"], c["file"], c["line"]) for c in candidates}
    assert ("src.upload.handleUpload", "ds:filesystem", "src/upload.ts", 10) in sources
    assert ("src.deleteJob.removeJob", "ds:filesystem", "src/deleteJob.ts", 12) in sources
    assert ("app.main.upload_cookies", "ds:filesystem", "app/main.py", 8) in sources
    assert ("app.cfg.save_cfg", "ds:filesystem", "app/cfg.py", 9) in sources
    assert ("internal.LoadConfig", "ds:filesystem", "internal/config.go", 14) in sources
    # os.LookupEnv must not emit a filesystem edge.
    assert ("internal.LoadConfig", "ds:filesystem", "internal/config.go", 15) not in sources


def test_in_repo_store_wrappers_and_singletons(tmp_path: Path) -> None:
    symbol_rows = [
        # TS singleton db in src/db/db.ts
        {
            "fqname": "src.db.db.db",
            "name": "db",
            "kind": "variable",
            "file_path": "src/db/db.ts",
            "start_line": 5,
            "end_line": 5,
        },
        {
            "fqname": "src.pages.user.register",
            "name": "register",
            "kind": "function",
            "file_path": "src/pages/user.ts",
            "start_line": 1,
            "end_line": 20,
        },
        # Rust Store struct in src/store.rs
        {
            "fqname": "kanzo.store.Store",
            "name": "Store",
            "kind": "struct",
            "file_path": "src/store.rs",
            "start_line": 1,
            "end_line": 30,
        },
        {
            "fqname": "kanzo.store.Store.open",
            "name": "open",
            "kind": "method",
            "file_path": "src/store.rs",
            "start_line": 10,
            "end_line": 20,
        },
        {
            "fqname": "kanzo.home.Home.store",
            "name": "store",
            "kind": "method",
            "file_path": "src/home.rs",
            "start_line": 1,
            "end_line": 15,
        },
        # Python AtomicJsonStore class in app/state_store.py
        {
            "fqname": "app.state_store.AtomicJsonStore",
            "name": "AtomicJsonStore",
            "kind": "class",
            "file_path": "app/state_store.py",
            "start_line": 1,
            "end_line": 30,
        },
        {
            "fqname": "app.state_store.AtomicJsonStore.load",
            "name": "load",
            "kind": "method",
            "file_path": "app/state_store.py",
            "start_line": 5,
            "end_line": 15,
        },
        {
            "fqname": "app.subscriptions.SubManager.__init__",
            "name": "__init__",
            "kind": "method",
            "file_path": "app/subscriptions.py",
            "start_line": 1,
            "end_line": 10,
        },
    ]
    symbols_by_fqname = {s["fqname"]: s for s in symbol_rows}
    symbols_by_file: dict[str, list[dict[str, object]]] = {}
    for sym in symbol_rows:
        symbols_by_file.setdefault(str(sym["file_path"]), []).append(sym)

    boundaries = {
        "ds:sqlite": {
            "boundary": "datastore",
            "kind": "sql",
            "canonical": "sqlite",
            "label": "SQLite",
            "evidence": {"src/db/db.ts:1", "src/store.rs:12"},
            "rule_ids": {"builtin:bun:sqlite", "builtin:cargo.rusqlite"},
        },
        "ds:filesystem": {
            "boundary": "datastore",
            "kind": "filesystem",
            "canonical": "filesystem",
            "label": "Filesystem storage",
            "evidence": {"app/state_store.py:8"},
            "rule_ids": {"builtin:python.open"},
        },
    }
    ref_rows = [
        {
            "symbol_fqname": "src.db.db.db.query",
            "file_path": "src/pages/user.ts",
            "line": 10,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "kanzo.store.Store.open",
            "file_path": "src/home.rs",
            "line": 5,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "AtomicJsonStore",
            "file_path": "app/subscriptions.py",
            "line": 4,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "constructor_call",
        },
    ]
    candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        [],
        ref_rows,
        [],
        repo=tmp_path,
        rules=None,
        eco_by_file={},
        boundaries=boundaries,
    )
    got = {(c["source_fqname"], c["target"], c["file"], c["line"]) for c in candidates}
    assert ("src.pages.user.register", "ds:sqlite", "src/pages/user.ts", 10) in got
    assert ("kanzo.home.Home.store", "ds:sqlite", "src/home.rs", 5) in got
    assert (
        "app.subscriptions.SubManager.__init__",
        "ds:filesystem",
        "app/subscriptions.py",
        4,
    ) in got


def test_bun_non_fs_apis_do_not_record_filesystem_evidence() -> None:
    symbols_by_file = {
        "src/server.ts": [
            {
                "fqname": "src.server.start",
                "kind": "function",
                "start_line": 1,
                "end_line": 20,
            },
        ],
    }
    ref_rows = [
        {
            "symbol_fqname": "Bun.serve",
            "file_path": "src/server.ts",
            "line": 5,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "Bun.password.hash",
            "file_path": "src/server.ts",
            "line": 8,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
    ]
    unresolved_rows = [
        {
            "raw_symbol": "bun",
            "file_path": "src/server.ts",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
    ]
    boundaries, candidates = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        {},
        eco_by_file={"src/server.ts": "npm"},
    )
    assert "ds:filesystem" not in boundaries
    assert candidates == []


def test_stdlib_fs_classify_as_applies_when_root_already_external_and_preserves_specific_rules() -> (
    None
):
    symbols_by_file = {
        "src/deleteJob.ts": [
            {
                "fqname": "src.deleteJob.removeJob",
                "kind": "function",
                "start_line": 1,
                "end_line": 20,
            },
        ],
        "app/main.py": [
            {
                "fqname": "app.main.upload_cookies",
                "kind": "function",
                "start_line": 1,
                "end_line": 20,
            },
        ],
        "app/cfg.py": [
            {"fqname": "app.cfg.save_cfg", "kind": "function", "start_line": 1, "end_line": 25},
        ],
    }
    ref_rows = [
        {
            "symbol_fqname": "rmSync",
            "file_path": "src/deleteJob.ts",
            "line": 12,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "open",
            "file_path": "app/main.py",
            "line": 8,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "p.write_text",
            "file_path": "app/cfg.py",
            "line": 9,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "shelve.open",
            "file_path": "app/cfg.py",
            "line": 15,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
    ]
    unresolved_rows = [
        {
            "raw_symbol": "node:fs",
            "file_path": "src/deleteJob.ts",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
        {
            "raw_symbol": "pathlib.Path",
            "file_path": "app/cfg.py",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
        {
            "raw_symbol": "rmSync",
            "file_path": "src/other.ts",
            "line": 1,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "raw_symbol": "open",
            "file_path": "app/other.py",
            "line": 1,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "raw_symbol": "p.other",
            "file_path": "app/other.py",
            "line": 2,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
    ]
    eco_by_file = {
        "src/deleteJob.ts": "npm",
        "src/other.ts": "npm",
        "app/main.py": "pypi",
        "app/cfg.py": "pypi",
        "app/other.py": "pypi",
    }
    boundaries, candidates = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        {},
        eco_by_file=eco_by_file,
    )
    sources = {(c["source_fqname"], c["target"], c["file"], c["line"]) for c in candidates}
    assert ("src.deleteJob.removeJob", "ds:filesystem", "src/deleteJob.ts", 12) in sources
    assert ("app.main.upload_cookies", "ds:filesystem", "app/main.py", 8) in sources
    assert ("app.cfg.save_cfg", "ds:filesystem", "app/cfg.py", 9) in sources
    assert ("app.cfg.save_cfg", "ds:filesystem", "app/cfg.py", 15) in sources
    assert "builtin:python.shelve" in boundaries["ds:filesystem"]["rule_ids"]
