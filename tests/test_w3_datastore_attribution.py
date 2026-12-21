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


def test_stdlib_fs_classify_as_applies_when_root_already_external_and_preserves_specific_rules() -> (  # noqa: E501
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
            "symbol_fqname": "os.unlink",
            "file_path": "app/cfg.py",
            "line": 15,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "dialog.open",
            "file_path": "app/cfg.py",
            "line": 18,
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
    assert ("app.cfg.save_cfg", "ds:filesystem", "app/cfg.py", 18) not in sources
    assert "builtin:python.os.unlink" in boundaries["ds:filesystem"]["rule_ids"]


def test_in_repo_store_wrappers_precision_bounds(tmp_path: Path) -> None:
    symbol_rows = [
        # Non-store service class with one datastore method and one pure method
        {
            "fqname": "app.order.OrderService",
            "name": "OrderService",
            "kind": "class",
            "file_path": "app/order.py",
            "start_line": 1,
            "end_line": 30,
        },
        {
            "fqname": "app.order.OrderService.save",
            "name": "save",
            "kind": "method",
            "file_path": "app/order.py",
            "start_line": 5,
            "end_line": 12,
        },
        {
            "fqname": "app.order.OrderService.calculate_tax",
            "name": "calculate_tax",
            "kind": "method",
            "file_path": "app/order.py",
            "start_line": 15,
            "end_line": 22,
        },
        {
            "fqname": "app.api.checkout",
            "name": "checkout",
            "kind": "function",
            "file_path": "app/api.py",
            "start_line": 1,
            "end_line": 20,
        },
        # Multi-store wrapper class: read_sqlite touches sqlite, dump touches filesystem
        {
            "fqname": "app.dual_store.DualStore",
            "name": "DualStore",
            "kind": "class",
            "file_path": "app/dual_store.py",
            "start_line": 1,
            "end_line": 30,
        },
        {
            "fqname": "app.dual_store.DualStore.read_sqlite",
            "name": "read_sqlite",
            "kind": "method",
            "file_path": "app/dual_store.py",
            "start_line": 5,
            "end_line": 12,
        },
        {
            "fqname": "app.dual_store.DualStore.dump",
            "name": "dump",
            "kind": "method",
            "file_path": "app/dual_store.py",
            "start_line": 15,
            "end_line": 22,
        },
        # Store struct in Rust vs unrelated UI Store constructor in TS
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
            "fqname": "web.ui.App",
            "name": "App",
            "kind": "function",
            "file_path": "web/ui/App.tsx",
            "start_line": 1,
            "end_line": 20,
        },
        # Python store in app/ vs unimported constructor call in other_pkg/
        {
            "fqname": "app.state_store.StateStore",
            "name": "StateStore",
            "kind": "class",
            "file_path": "app/state_store.py",
            "start_line": 1,
            "end_line": 20,
        },
        {
            "fqname": "app.state_store.StateStore.load",
            "name": "load",
            "kind": "method",
            "file_path": "app/state_store.py",
            "start_line": 5,
            "end_line": 15,
        },
        {
            "fqname": "other_pkg.view.render",
            "name": "render",
            "kind": "function",
            "file_path": "other_pkg/view.py",
            "start_line": 1,
            "end_line": 20,
        },
        # Generic `client` variable in a file with datastore call evidence
        {
            "fqname": "app.state_store.client",
            "name": "client",
            "kind": "variable",
            "file_path": "app/state_store.py",
            "start_line": 22,
            "end_line": 22,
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
            "evidence": {"app/order.py:8", "app/dual_store.py:8", "src/store.rs:12"},
            "call_evidence": {"app/order.py:8", "app/dual_store.py:8", "src/store.rs:12"},
            "rule_ids": {"builtin:cargo.rusqlite"},
        },
        "ds:filesystem": {
            "boundary": "datastore",
            "kind": "filesystem",
            "canonical": "filesystem",
            "label": "Filesystem storage",
            "evidence": {"app/dual_store.py:18", "app/state_store.py:8"},
            "call_evidence": {"app/dual_store.py:18", "app/state_store.py:8"},
            "rule_ids": {"builtin:python.open"},
        },
    }
    ref_rows = [
        {
            "symbol_fqname": "app.order.OrderService.calculate_tax",
            "file_path": "app/api.py",
            "line": 5,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "app.dual_store.DualStore.read_sqlite",
            "file_path": "app/api.py",
            "line": 8,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "app.state_store.client.get",
            "file_path": "app/api.py",
            "line": 10,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "Store",
            "file_path": "web/ui/App.tsx",
            "line": 6,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "constructor_call",
        },
        {
            "symbol_fqname": "StateStore",
            "file_path": "other_pkg/view.py",
            "line": 6,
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
    assert ("app.api.checkout", "ds:sqlite", "app/api.py", 5) not in got
    assert ("app.api.checkout", "ds:sqlite", "app/api.py", 8) in got
    assert ("app.api.checkout", "ds:filesystem", "app/api.py", 8) not in got
    assert ("app.api.checkout", "ds:filesystem", "app/api.py", 10) not in got
    assert ("web.ui.App", "ds:sqlite", "web/ui/App.tsx", 6) not in got
    assert ("other_pkg.view.render", "ds:filesystem", "other_pkg/view.py", 6) not in got


def test_import_only_and_repo_caller_evidence_do_not_propagate(tmp_path: Path) -> None:
    symbol_rows = [
        # File that only imports bun:sqlite (no call) and defines `db`
        {
            "fqname": "src.types.db",
            "name": "db",
            "kind": "variable",
            "file_path": "src/types.ts",
            "start_line": 5,
            "end_line": 5,
        },
        {
            "fqname": "src.pages.view",
            "name": "view",
            "kind": "function",
            "file_path": "src/pages.ts",
            "start_line": 1,
            "end_line": 20,
        },
        # Java repo + service wrapper named UserStore calling UserRepo
        {
            "fqname": "com.acme.UserRepo",
            "name": "UserRepo",
            "kind": "interface",
            "file_path": "src/UserRepo.java",
            "start_line": 1,
            "end_line": 10,
        },
        {
            "fqname": "com.acme.UserRepo.findAll",
            "name": "findAll",
            "kind": "method",
            "file_path": "src/UserRepo.java",
            "start_line": 3,
            "end_line": 3,
        },
        {
            "fqname": "com.acme.UserStore",
            "name": "UserStore",
            "kind": "class",
            "file_path": "src/UserStore.java",
            "start_line": 1,
            "end_line": 20,
        },
        {
            "fqname": "com.acme.UserStore.listUsers",
            "name": "listUsers",
            "kind": "method",
            "file_path": "src/UserStore.java",
            "start_line": 5,
            "end_line": 12,
        },
        {
            "fqname": "com.acme.UserController.index",
            "name": "index",
            "kind": "method",
            "file_path": "src/UserController.java",
            "start_line": 1,
            "end_line": 15,
        },
    ]
    symbols_by_fqname = {s["fqname"]: s for s in symbol_rows}
    symbols_by_file: dict[str, list[dict[str, object]]] = {}
    for sym in symbol_rows:
        symbols_by_file.setdefault(str(sym["file_path"]), []).append(sym)

    ref_rows = [
        {
            "symbol_fqname": "src.types.db.query",
            "file_path": "src/pages.ts",
            "line": 10,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "com.acme.UserRepo.findAll",
            "file_path": "src/UserStore.java",
            "line": 8,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
        {
            "symbol_fqname": "com.acme.UserStore.listUsers",
            "file_path": "src/UserController.java",
            "line": 6,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
    ]
    unresolved_rows = [
        {
            "raw_symbol": "bun:sqlite",
            "file_path": "src/types.ts",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
    ]
    boundaries, _ = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file={"src/types.ts": "npm", "src/pages.ts": "npm"},
    )
    symbol_relations = [
        {
            "source_fqname": "com.acme.UserRepo",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
        },
    ]
    candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        symbol_relations,
        ref_rows,
        [],
        repo=tmp_path,
        rules=None,
        eco_by_file={
            "src/types.ts": "npm",
            "src/pages.ts": "npm",
            "src/UserRepo.java": "maven",
            "src/UserStore.java": "maven",
            "src/UserController.java": "maven",
        },
        boundaries=boundaries,
    )
    got = {(c["source_fqname"], c["target"], c["file"], c["line"]) for c in candidates}
    assert ("src.pages.view", "ds:sqlite", "src/pages.ts", 10) not in got
    assert ("com.acme.UserStore.listUsers", "ds:jpa", "src/UserStore.java", 8) in got
    assert ("com.acme.UserController.index", "ds:jpa", "src/UserController.java", 6) not in got


def test_constructor_instantiated_singleton_propagates_end_to_end(tmp_path: Path) -> None:
    symbol_rows = [
        {
            "fqname": "src.db.db.db",
            "name": "db",
            "kind": "variable",
            "file_path": "src/db/db.ts",
            "start_line": 3,
            "end_line": 3,
        },
        {
            "fqname": "src.pages.user.register",
            "name": "register",
            "kind": "function",
            "file_path": "src/pages/user.ts",
            "start_line": 1,
            "end_line": 20,
        },
    ]
    symbols_by_fqname = {s["fqname"]: s for s in symbol_rows}
    symbols_by_file: dict[str, list[dict[str, object]]] = {}
    for sym in symbol_rows:
        symbols_by_file.setdefault(str(sym["file_path"]), []).append(sym)

    ref_rows = [
        {
            "symbol_fqname": "bun:sqlite.Database",
            "file_path": "src/db/db.ts",
            "line": 3,
            "col": 18,
            "ref_kind": "call",
            "ref_role": "constructor_call",
        },
        {
            "symbol_fqname": "src.db.db.db.query",
            "file_path": "src/pages/user.ts",
            "line": 10,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "method_call",
        },
    ]
    unresolved_rows = [
        {
            "raw_symbol": "bun:sqlite",
            "file_path": "src/db/db.ts",
            "line": 1,
            "ref_kind": "import",
            "ref_role": "import",
        },
    ]
    eco_by_file = {"src/db/db.ts": "npm", "src/pages/user.ts": "npm"}
    boundaries, direct_candidates = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file=eco_by_file,
    )
    assert direct_candidates == []
    assert "src/db/db.ts:3" in boundaries["ds:sqlite"]["call_evidence"]
    candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        [],
        ref_rows,
        [],
        repo=tmp_path,
        rules=None,
        eco_by_file=eco_by_file,
        boundaries=boundaries,
    )
    got = {(c["source_fqname"], c["target"], c["file"], c["line"]) for c in candidates}
    assert ("src.pages.user.register", "ds:sqlite", "src/pages/user.ts", 10) in got


def test_unrelated_import_with_same_simple_name_does_not_match_store_type(tmp_path: Path) -> None:
    symbol_rows = [
        {
            "fqname": "src.db.store.Store",
            "name": "Store",
            "kind": "class",
            "file_path": "src/db/store.ts",
            "start_line": 1,
            "end_line": 20,
        },
        {
            "fqname": "src.db.store.Store.save",
            "name": "save",
            "kind": "method",
            "file_path": "src/db/store.ts",
            "start_line": 5,
            "end_line": 12,
        },
        {
            "fqname": "src.ui.app.initRedux",
            "name": "initRedux",
            "kind": "function",
            "file_path": "src/ui/app.ts",
            "start_line": 1,
            "end_line": 20,
        },
        {
            "fqname": "src.api.handler.initDb",
            "name": "initDb",
            "kind": "function",
            "file_path": "src/api/handler.ts",
            "start_line": 1,
            "end_line": 20,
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
            "evidence": {"src/db/store.ts:8"},
            "call_evidence": {"src/db/store.ts:8"},
            "rule_ids": {"builtin:bun:sqlite"},
        },
    }
    ref_rows = [
        {
            "symbol_fqname": "redux.Store",
            "file_path": "src/ui/app.ts",
            "line": 1,
            "col": 0,
            "ref_kind": "import",
            "ref_role": "import",
        },
        {
            "symbol_fqname": "Store",
            "file_path": "src/ui/app.ts",
            "line": 5,
            "col": 0,
            "ref_kind": "call",
            "ref_role": "constructor_call",
        },
        {
            "symbol_fqname": "db.store.Store",
            "file_path": "src/api/handler.ts",
            "line": 1,
            "col": 0,
            "ref_kind": "import",
            "ref_role": "import",
        },
        {
            "symbol_fqname": "Store",
            "file_path": "src/api/handler.ts",
            "line": 5,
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
    assert ("src.ui.app.initRedux", "ds:sqlite", "src/ui/app.ts", 5) not in got
    assert ("src.api.handler.initDb", "ds:sqlite", "src/api/handler.ts", 5) in got


def test_rust_std_fs_calls_emit_filesystem_edges_end_to_end(tmp_path: Path) -> None:
    """Rust ``std::fs`` calls reach the ``builtin:cargo.std.fs`` rule in a real index.

    Oracle: ``std::fs`` is Rust's stdlib filesystem module (doc.rust-lang.org/std/fs), so
    both the fully qualified ``std::fs::write`` and ``use std::fs; fs::read_to_string``
    forms touch the filesystem. ``std::env::var`` is not filesystem I/O and must stay
    unattributed, so a plugin that let every ``std`` call through would be rejected.
    """
    import json

    from arch_indexer.indexer import run_index

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "fsapp"\nversion = "0.1.0"\n\n[dependencies]\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "use std::fs;\n\n"
        "pub fn save_qualified(body: &str) {\n"
        '    std::fs::write("out.txt", body).unwrap();\n'
        "}\n\n"
        "pub fn load_imported() -> String {\n"
        '    fs::read_to_string("in.txt").unwrap()\n'
        "}\n\n"
        "pub fn read_env() -> String {\n"
        '    std::env::var("HOME").unwrap_or_default()\n'
        "}\n",
        encoding="utf-8",
    )
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    fs_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:filesystem"
    }
    assert any(s.endswith("save_qualified") for s in fs_sources), fs_sources
    assert any(s.endswith("load_imported") for s in fs_sources), fs_sources
    assert not any(s.endswith("read_env") for s in fs_sources), fs_sources
    assert not any(
        str(e.get("source", "")).endswith("read_env")
        and str(e.get("target", "")).startswith(("ds:", "ext:"))
        for e in graph.get("edges", [])
    )


def test_node_fs_default_and_namespace_imports_emit_filesystem_edges_end_to_end(
    tmp_path: Path,
) -> None:
    """Default and namespace bindings of ``node:fs`` reach ``ds:filesystem`` in a real index.

    Oracle: Node documents ``node:fs`` as the filesystem module and ``fs.writeFileSync`` /
    ``readFileSync`` as file I/O (nodejs.org/api/fs.html), regardless of the local binding
    import form (``import fs from`` or ``import * as fs from``), exactly as for ``"fs"``.
    ``node:os.hostname`` is not filesystem I/O and a same-named method on an unrelated object
    must stay unattributed,
    so a rewrite that treated every ``<x>.writeFileSync`` as fs would be rejected.
    """
    import json

    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "fsapp", "version": "0.1.0"}', "utf-8")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.ts").write_text(
        'import fs from "node:fs";\n\n'
        "export function saveDefault(body: string) {\n"
        '  fs.writeFileSync("out.txt", body);\n'
        "}\n",
        encoding="utf-8",
    )
    (src / "b.ts").write_text(
        'import * as fs from "node:fs";\n'
        'import * as os from "node:os";\n\n'
        "export function loadNamespace(): string {\n"
        '  return fs.readFileSync("in.txt", "utf-8");\n'
        "}\n\n"
        "export function host(): string {\n"
        "  return os.hostname();\n"
        "}\n\n"
        "export function decoy(store: { writeFileSync(p: string): void }) {\n"
        '  store.writeFileSync("x");\n'
        "}\n",
        encoding="utf-8",
    )
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    fs_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:filesystem"
    }
    assert any(s.endswith("saveDefault") for s in fs_sources), fs_sources
    assert any(s.endswith("loadNamespace") for s in fs_sources), fs_sources
    assert not any(s.endswith(("host", "decoy")) for s in fs_sources), fs_sources


def test_imported_store_wrapper_constructor_propagates_end_to_end(tmp_path: Path) -> None:
    """Constructing an imported in-repo store wrapper attributes its datastore to the caller.

    Oracle: ``sqlite3.connect`` opens a SQLite database (docs.python.org/3/library/sqlite3),
    so a function that constructs ``TodoStore`` (whose ``__init__`` connects) touches SQLite.
    The Python plugin resolves ``TodoStore(...)`` to the dotted ``app.todo_store.TodoStore``;
    a lookup that only matched undotted type names would drop this edge. ``Formatter`` also
    connects but is not store-named, and ``greet`` touches nothing, so both must stay
    unattributed, rejecting a rewrite that propagated every class constructor.
    """
    import json

    from arch_indexer.indexer import run_index

    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    pkg = tmp_path / "app"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "todo_store.py").write_text(
        "import sqlite3\n\n\n"
        "class TodoStore:\n"
        "    def __init__(self, path):\n"
        "        self.conn = sqlite3.connect(path)\n",
        encoding="utf-8",
    )
    (pkg / "formatter.py").write_text(
        "import sqlite3\n\n\n"
        "class Formatter:\n"
        "    def fmt(self, x):\n"
        '        sqlite3.connect("audit.db")\n'
        "        return str(x)\n",
        encoding="utf-8",
    )
    (pkg / "web.py").write_text(
        "from app.todo_store import TodoStore\n"
        "from app.formatter import Formatter\n\n\n"
        "def add_todo():\n"
        '    return TodoStore("app.db")\n\n\n'
        "def format_value():\n"
        '    return Formatter().fmt("x")\n\n\n'
        "def greet(name):\n"
        '    return "hi " + name\n',
        encoding="utf-8",
    )
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    sqlite_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:sqlite"
    }
    assert any(s.endswith("web.add_todo") for s in sqlite_sources), sqlite_sources
    assert not any(s.endswith("web.format_value") for s in sqlite_sources), sqlite_sources
    assert not any(s.endswith("web.greet") for s in sqlite_sources), sqlite_sources


def test_ts_bun_sqlite_singleton_propagates_end_to_end(tmp_path: Path) -> None:
    """Exported TS ``bun:sqlite`` singleton ``db`` propagates ``ds:sqlite`` to callers."""
    import json

    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "bunapp", "version": "0.1.0"}', "utf-8")
    db_dir = tmp_path / "src" / "db"
    routes_dir = tmp_path / "src" / "routes"
    db_dir.mkdir(parents=True)
    routes_dir.mkdir(parents=True)
    (db_dir / "db.ts").write_text(
        'import { Database } from "bun:sqlite";\n\nexport const db = new Database("app.db");\n',
        encoding="utf-8",
    )
    (routes_dir / "register.ts").write_text(
        'import { db } from "../db/db";\n\n'
        "export function registerUser(name: string) {\n"
        '  return db.query("INSERT INTO users (name) VALUES (?)").run(name);\n'
        "}\n\n"
        "export function formatName(name: string): string {\n"
        "  return name.trim();\n"
        "}\n\n"
        "export function decoyQuery(helper: { query(s: string): void }) {\n"
        '  helper.query("SELECT 1");\n'
        "}\n",
        encoding="utf-8",
    )
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    sqlite_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:sqlite"
    }
    assert any(s.endswith("register.registerUser") for s in sqlite_sources), sqlite_sources
    assert not any(
        s.endswith(("register.formatName", "register.decoyQuery")) for s in sqlite_sources
    ), sqlite_sources


def test_node_fs_renamed_default_and_namespace_imports_end_to_end(tmp_path: Path) -> None:
    """Renamed default and namespace ``node:fs`` bindings emit ``ds:filesystem`` edges."""
    import json

    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "fsalias", "version": "0.1.0"}', "utf-8")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.ts").write_text(
        'import myFs from "node:fs";\n\n'
        "export function saveRenamedDefault(body: string) {\n"
        '  myFs.writeFileSync("out.txt", body);\n'
        "}\n",
        encoding="utf-8",
    )
    (src / "b.ts").write_text(
        'import * as nfs from "node:fs";\n\n'
        "export function loadRenamedNamespace(): string {\n"
        '  return nfs.readFileSync("in.txt", "utf-8");\n'
        "}\n\n"
        "export function decoy(store: { writeFileSync(p: string): void }) {\n"
        '  store.writeFileSync("x");\n'
        "}\n",
        encoding="utf-8",
    )
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    fs_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:filesystem"
    }
    assert any(s.endswith("saveRenamedDefault") for s in fs_sources), fs_sources
    assert any(s.endswith("loadRenamedNamespace") for s in fs_sources), fs_sources
    assert not any(s.endswith("decoy") for s in fs_sources), fs_sources


def test_ts_external_ctor_call_arg_override_does_not_leak_orm_boundary(tmp_path: Path) -> None:
    """ES-imported ``DataSource`` singleton with ``type: 'postgres'`` emits ``ds:postgres``.

    It must not also emit ``ds:typeorm``.
    """
    import json

    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "pgapp", "version": "0.1.0"}', "utf-8")
    db_dir = tmp_path / "src" / "db"
    routes_dir = tmp_path / "src" / "routes"
    db_dir.mkdir(parents=True)
    routes_dir.mkdir(parents=True)
    (db_dir / "db.ts").write_text(
        'import { DataSource } from "typeorm";\n\n'
        'export const db = new DataSource({ type: "postgres" });\n',
        encoding="utf-8",
    )
    (routes_dir / "users.ts").write_text(
        'import { db } from "../db/db";\n\n'
        "export function listUsers() {\n"
        '  return db.query("SELECT * FROM users");\n'
        "}\n",
        encoding="utf-8",
    )
    assert run_index(tmp_path, offline=True, cache_dir=tmp_path / ".cache") in (0, 2)
    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = graph.get("edges", [])
    pg_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:postgres"}
    typeorm_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:typeorm"}
    assert any(s.endswith("users.listUsers") for s in pg_sources), pg_sources
    assert not typeorm_sources, typeorm_sources


def test_ts_scip_tier1_singleton_and_node_fs_aliases_propagate_end_to_end(tmp_path: Path) -> None:
    """Tier-1 SCIP TS repos with ``tsconfig.json`` propagate store attribution.

    Covers singletons, ``call_arg`` overrides, and ``node:fs`` aliases without
    duplicating SCIP refs.
    """
    import json
    import sqlite3
    from unittest.mock import MagicMock, patch

    from arch_indexer import scip_pb2
    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "scipapp", "version": "0.1.0"}', "utf-8")
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"target": "ES2022", "module": "ESNext", "strict": false}}',
        "utf-8",
    )
    db_dir = tmp_path / "src" / "db"
    routes_dir = tmp_path / "src" / "routes"
    db_dir.mkdir(parents=True)
    routes_dir.mkdir(parents=True)

    (db_dir / "db.ts").write_text(
        'import { Database } from "bun:sqlite";\n\nexport const db = new Database("app.db");\n',
        encoding="utf-8",
    )
    (db_dir / "pg.ts").write_text(
        'import { DataSource } from "typeorm";\n\n'
        'const pgDb = new DataSource({ type: "postgres" });\n'
        "export { pgDb };\n",
        encoding="utf-8",
    )
    (routes_dir / "util.ts").write_text(
        "export function helper() {\n  return 1;\n}\n",
        encoding="utf-8",
    )
    (routes_dir / "register.ts").write_text(
        'import { db } from "../db/db";\n'
        'import { pgDb } from "../db/pg";\n'
        'import { helper } from "./util";\n\n'
        "export function registerUser(name: string) {\n"
        "  helper();\n"
        '  return db.query("INSERT INTO users (name) VALUES (?)").run(name);\n'
        "}\n\n"
        "export function listUsers() {\n"
        '  return pgDb.query("SELECT * FROM users");\n'
        "}\n\n"
        "export function formatName(name: string): string {\n"
        "  return name.trim();\n"
        "}\n\n"
        "export function decoyQuery(other: { query(s: string): void }) {\n"
        '  other.query("SELECT 1");\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "fs_alias.ts").write_text(
        'import myFs from "node:fs";\n'
        'import * as nfs from "node:fs";\n\n'
        "export function saveRenamedDefault(body: string) {\n"
        '  myFs.writeFileSync("out.txt", body);\n'
        "}\n\n"
        "export function loadRenamedNamespace(): string {\n"
        '  return nfs.readFileSync("in.txt", "utf-8");\n'
        "}\n\n"
        "export function decoy(store: { writeFileSync(p: string): void }) {\n"
        '  store.writeFileSync("x");\n'
        "}\n",
        encoding="utf-8",
    )

    db_mod = "scip-typescript npm scipapp 0.1.0 src/db/`db.ts`/"
    db_sym = f"{db_mod}db."
    pg_mod = "scip-typescript npm scipapp 0.1.0 src/db/`pg.ts`/"
    util_mod = "scip-typescript npm scipapp 0.1.0 src/routes/`util.ts`/"
    helper_sym = f"{util_mod}helper()."
    reg_mod = "scip-typescript npm scipapp 0.1.0 src/routes/`register.ts`/"
    fs_mod = "scip-typescript npm scipapp 0.1.0 src/`fs_alias.ts`/"

    scip_index = scip_pb2.Index(
        metadata=scip_pb2.Metadata(project_root=tmp_path.resolve().as_uri()),
        documents=[
            scip_pb2.Document(
                relative_path="src/db/db.ts",
                language="TypeScript",
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=db_sym,
                        display_name="db",
                        kind=scip_pb2.SymbolInformation.Kind.Constant,
                    )
                ],
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=db_mod,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=db_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[2, 13, 15],
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="src/db/pg.ts",
                language="TypeScript",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=pg_mod,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="src/routes/util.ts",
                language="TypeScript",
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=helper_sym,
                        display_name="helper",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    )
                ],
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=util_mod,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=helper_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 16, 22],
                        enclosing_range=[0, 0, 2, 1],
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="src/routes/register.ts",
                language="TypeScript",
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=f"{reg_mod}registerUser().",
                        display_name="registerUser",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=f"{reg_mod}listUsers().",
                        display_name="listUsers",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=f"{reg_mod}formatName().",
                        display_name="formatName",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=f"{reg_mod}decoyQuery().",
                        display_name="decoyQuery",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                ],
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=reg_mod,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=db_sym,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        range=[0, 9, 11],
                    ),
                    scip_pb2.Occurrence(
                        symbol=helper_sym,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        range=[2, 9, 15],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{reg_mod}registerUser().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[4, 16, 28],
                        enclosing_range=[4, 0, 7, 1],
                    ),
                    scip_pb2.Occurrence(
                        symbol=helper_sym,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        range=[5, 2, 8],
                    ),
                    scip_pb2.Occurrence(
                        symbol=db_sym,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        range=[6, 9, 11],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{reg_mod}listUsers().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[9, 16, 25],
                        enclosing_range=[9, 0, 11, 1],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{reg_mod}formatName().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[13, 16, 26],
                        enclosing_range=[13, 0, 15, 1],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{reg_mod}decoyQuery().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[17, 16, 26],
                        enclosing_range=[17, 0, 19, 1],
                    ),
                ],
            ),
            scip_pb2.Document(
                relative_path="src/fs_alias.ts",
                language="TypeScript",
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=f"{fs_mod}saveRenamedDefault().",
                        display_name="saveRenamedDefault",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=f"{fs_mod}loadRenamedNamespace().",
                        display_name="loadRenamedNamespace",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=f"{fs_mod}decoy().",
                        display_name="decoy",
                        kind=scip_pb2.SymbolInformation.Kind.Function,
                    ),
                ],
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=fs_mod,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[0, 0, 0],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{fs_mod}saveRenamedDefault().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[3, 16, 34],
                        enclosing_range=[3, 0, 5, 1],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{fs_mod}loadRenamedNamespace().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[7, 16, 36],
                        enclosing_range=[7, 0, 9, 1],
                    ),
                    scip_pb2.Occurrence(
                        symbol=f"{fs_mod}decoy().",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[11, 16, 21],
                        enclosing_range=[11, 0, 13, 1],
                    ),
                ],
            ),
        ],
    )
    scip_bytes = scip_index.SerializeToString()
    fake_bin = tmp_path / "fake-scip-typescript"
    fake_bin.write_text("", encoding="utf-8")

    import subprocess

    orig_run = subprocess.run

    def fake_run(cmd: list[str], **kwargs: object) -> object:
        if cmd and str(cmd[0]) == str(fake_bin):
            out_idx = cmd.index("--output") + 1
            Path(cmd[out_idx]).write_bytes(scip_bytes)
            return MagicMock(returncode=0, stdout="", stderr="")
        return orig_run(cmd, **kwargs)

    cache_dir = tmp_path / ".cache"
    with (
        patch(
            "arch_indexer.plugins.typescript_plugin.check_tool_status",
            return_value=MagicMock(installed=True, install_path=fake_bin),
        ),
        patch("arch_indexer.plugins.typescript_plugin.shutil.which", return_value="/usr/bin/node"),
        patch("arch_indexer.plugins.typescript_plugin.subprocess.run", side_effect=fake_run),
    ):
        assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)

    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        ts_tiers = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT path, tier FROM files WHERE language = 'typescript'"
            ).fetchall()
        }
        helper_calls = conn.execute(
            'SELECT symbol_fqname, line, col FROM "references" '
            "WHERE file_path = 'src/routes/register.ts' AND line = 6 AND ref_kind = 'call'"
        ).fetchall()
    assert ts_tiers and all(tier == "scip" for tier in ts_tiers.values()), ts_tiers
    assert len(helper_calls) == 1, helper_calls

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = graph.get("edges", [])
    sqlite_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:sqlite"}
    pg_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:postgres"}
    typeorm_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:typeorm"}
    fs_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:filesystem"}

    assert any(s.endswith("register.registerUser") for s in sqlite_sources), sqlite_sources
    assert not any(
        s.endswith(("register.formatName", "register.decoyQuery")) for s in sqlite_sources
    ), sqlite_sources
    assert any(s.endswith("register.listUsers") for s in pg_sources), pg_sources
    assert not typeorm_sources, typeorm_sources
    assert any(s.endswith("saveRenamedDefault") for s in fs_sources), fs_sources
    assert any(s.endswith("loadRenamedNamespace") for s in fs_sources), fs_sources
    assert not any(s.endswith("decoy") for s in fs_sources), fs_sources


def test_ts_scip_live_cli_singleton_and_node_fs_aliases_end_to_end(tmp_path: Path) -> None:
    """Live ``scip-typescript`` Tier-1 index with ``tsconfig.json``.

    Attributes singletons and ``node:fs`` aliases.
    """
    import json
    import shutil
    import sqlite3

    import pytest

    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.core.toolchain import check_tool_status, get_cache_dir
    from arch_indexer.indexer import run_index

    cache_dir = get_cache_dir()
    if not check_tool_status("scip-typescript", cache_dir=cache_dir).installed or not shutil.which(
        "node"
    ):
        pytest.skip("scip-typescript or node not installed")

    (tmp_path / "package.json").write_text('{"name": "liveapp", "version": "0.1.0"}', "utf-8")
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"target": "ES2022", "module": "ESNext", "strict": false}}',
        "utf-8",
    )
    db_dir = tmp_path / "src" / "db"
    routes_dir = tmp_path / "src" / "routes"
    db_dir.mkdir(parents=True)
    routes_dir.mkdir(parents=True)
    (db_dir / "db.ts").write_text(
        'import { Database } from "bun:sqlite";\n\nexport const db = new Database("app.db");\n',
        encoding="utf-8",
    )
    (routes_dir / "register.ts").write_text(
        'import { db } from "../db/db";\n\n'
        "export function registerUser(name: string) {\n"
        '  return db.query("INSERT INTO users (name) VALUES (?)").run(name);\n'
        "}\n\n"
        "export function formatName(name: string): string {\n"
        "  return name.trim();\n"
        "}\n\n"
        "export function decoyQuery(other: { query(s: string): void }) {\n"
        '  other.query("SELECT 1");\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "fs_alias.ts").write_text(
        'import myFs from "node:fs";\n'
        'import * as nfs from "node:fs";\n\n'
        "export function saveRenamedDefault(body: string) {\n"
        '  myFs.writeFileSync("out.txt", body);\n'
        "}\n\n"
        "export function loadRenamedNamespace(): string {\n"
        '  return nfs.readFileSync("in.txt", "utf-8");\n'
        "}\n\n"
        "export function decoy(store: { writeFileSync(p: string): void }) {\n"
        '  store.writeFileSync("x");\n'
        "}\n",
        encoding="utf-8",
    )

    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        ts_tiers = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT path, tier FROM files WHERE language = 'typescript'"
            ).fetchall()
        }
    assert ts_tiers and all(tier == "scip" for tier in ts_tiers.values()), ts_tiers

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = graph.get("edges", [])
    sqlite_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:sqlite"}
    fs_sources = {str(e["source"]) for e in edges if e.get("target") == "ds:filesystem"}

    assert any(s.endswith("register.registerUser") for s in sqlite_sources), sqlite_sources
    assert not any(
        s.endswith(("register.formatName", "register.decoyQuery")) for s in sqlite_sources
    ), sqlite_sources
    assert any(s.endswith("saveRenamedDefault") for s in fs_sources), fs_sources
    assert any(s.endswith("loadRenamedNamespace") for s in fs_sources), fs_sources
    assert not any(s.endswith("decoy") for s in fs_sources), fs_sources


def test_ts_named_import_drizzle_factory_singleton_gets_datastore_edge(tmp_path: Path) -> None:
    """Named-import ``drizzle(...)`` singleton resolves to package fqname and ``ds:drizzle``."""
    import json
    import sqlite3

    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "drizzleapp", "version": "0.1.0"}', "utf-8")
    db_dir = tmp_path / "src" / "db"
    routes_dir = tmp_path / "src" / "routes"
    db_dir.mkdir(parents=True)
    routes_dir.mkdir(parents=True)
    (db_dir / "index.ts").write_text(
        'import { drizzle } from "drizzle-orm/better-sqlite3";\n\n'
        'export const db = drizzle("app.db");\n',
        encoding="utf-8",
    )
    (routes_dir / "users.ts").write_text(
        'import { db } from "../db/index";\n\n'
        "export function listUsers() {\n"
        '  return db.select().from("users");\n'
        "}\n\n"
        "export function decoyHelper() {\n"
        "  const drizzle = () => null;\n"
        "  return drizzle();\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        call_fqnames = {
            row[0]
            for row in conn.execute(
                "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'call'"
            ).fetchall()
        }
    assert "drizzle-orm/better-sqlite3.drizzle" in call_fqnames, call_fqnames

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    drizzle_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:drizzle"
    }
    assert any(s.endswith("listUsers") for s in drizzle_sources), drizzle_sources
    assert not any(s.endswith("decoyHelper") for s in drizzle_sources), drizzle_sources


def test_ts_named_import_mariadb_create_pool_singleton_gets_datastore_edge(tmp_path: Path) -> None:
    """Named-import ``createPool(...)`` from ``mariadb`` resolves to ``mariadb.createPool``."""
    import json
    import sqlite3

    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "mariaapp", "version": "0.1.0"}', "utf-8")
    src = tmp_path / "src"
    src.mkdir()
    (src / "pool.ts").write_text(
        'import { createPool } from "mariadb";\n\n'
        'export const pool = createPool({ host: "localhost" });\n',
        encoding="utf-8",
    )
    (src / "repo.ts").write_text(
        'import { pool } from "./pool";\n\n'
        "export function getRows() {\n"
        '  return pool.query("SELECT 1");\n'
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        call_fqnames = {
            row[0]
            for row in conn.execute(
                "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'call'"
            ).fetchall()
        }
    assert "mariadb.createPool" in call_fqnames, call_fqnames

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    maria_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:mariadb"
    }
    assert any(s.endswith("getRows") for s in maria_sources), maria_sources


def test_ts_renamed_named_node_fs_import_gets_filesystem_edge(tmp_path: Path) -> None:
    """Renamed named ``node:fs`` import (``writeFileSync as save``) gets ``ds:filesystem``."""
    import json
    import sqlite3

    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "fsnamed", "version": "0.1.0"}', "utf-8")
    src = tmp_path / "src"
    src.mkdir()
    (src / "writer.ts").write_text(
        'import { writeFileSync as save } from "node:fs";\n\n'
        "export function persist(path: string, data: string) {\n"
        "  save(path, data);\n"
        "}\n\n"
        "export function shadowedSave() {\n"
        "  const save = (p: string) => p;\n"
        '  return save("local");\n'
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        call_fqnames = {
            row[0]
            for row in conn.execute(
                "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'call'"
            ).fetchall()
        }
    assert "node:fs.writeFileSync" in call_fqnames, call_fqnames

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    fs_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:filesystem"
    }
    assert any(s.endswith("persist") for s in fs_sources), fs_sources
    assert not any(s.endswith("shadowedSave") for s in fs_sources), fs_sources


def test_ts_cjs_destructured_require_bare_external_call(tmp_path: Path) -> None:
    """CommonJS destructured ``require('mariadb')`` bare call resolves to ``mariadb.createPool``."""
    import json
    import sqlite3

    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.indexer import run_index

    (tmp_path / "package.json").write_text('{"name": "cjsapp", "version": "0.1.0"}', "utf-8")
    src = tmp_path / "src"
    src.mkdir()
    (src / "db.js").write_text(
        'const { createPool } = require("mariadb");\n'
        'const pool = createPool({ host: "localhost" });\n'
        "module.exports = { pool };\n",
        encoding="utf-8",
    )
    (src / "repo.js").write_text(
        'const { pool } = require("./db");\n\n'
        "function getRows() {\n"
        '  return pool.query("SELECT 1");\n'
        "}\n"
        "module.exports = { getRows };\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        call_fqnames = {
            row[0]
            for row in conn.execute(
                "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'call'"
            ).fetchall()
        }
    assert "mariadb.createPool" in call_fqnames, call_fqnames

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    maria_sources = {
        str(e["source"]) for e in graph.get("edges", []) if e.get("target") == "ds:mariadb"
    }
    assert any(s.endswith("getRows") for s in maria_sources), graph.get("edges")


def test_ts_scip_live_cli_bare_named_external_calls_end_to_end(tmp_path: Path) -> None:
    """Live ``scip-typescript`` Tier-1 index attributes bare named external calls."""
    import json
    import shutil
    import sqlite3

    import pytest

    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.core.toolchain import check_tool_status, get_cache_dir
    from arch_indexer.indexer import run_index

    cache_dir = get_cache_dir()
    if not check_tool_status("scip-typescript", cache_dir=cache_dir).installed or not shutil.which(
        "node"
    ):
        pytest.skip("scip-typescript or node not installed")

    (tmp_path / "package.json").write_text('{"name": "livebare", "version": "0.1.0"}', "utf-8")
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"target": "ES2022", "module": "ESNext", "strict": false}}',
        "utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "db.ts").write_text(
        'import { drizzle } from "drizzle-orm/better-sqlite3";\n'
        'import { createPool } from "mariadb";\n'
        'import { writeFileSync as save } from "node:fs";\n\n'
        'export const db = drizzle("app.db");\n'
        'export const pool = createPool({ host: "localhost" });\n\n'
        "export function persist(path: string, data: string): void {\n"
        "  save(path, data);\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "routes.ts").write_text(
        'import { db, pool } from "./db";\n\n'
        "export function listUsers() {\n"
        '  return db.select().from("users");\n'
        "}\n\n"
        "export function getRows() {\n"
        '  return pool.query("SELECT 1");\n'
        "}\n",
        encoding="utf-8",
    )

    assert run_index(tmp_path, offline=True, cache_dir=cache_dir) in (0, 2)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with sqlite3.connect(db_path) as conn:
        ts_tiers = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT path, tier FROM files WHERE language = 'typescript'"
            ).fetchall()
        }
    assert ts_tiers and all(tier == "scip" for tier in ts_tiers.values()), ts_tiers

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = graph.get("edges", [])
    assert any(e.get("target") == "ds:drizzle" for e in edges), edges
    assert any(e.get("target") == "ds:mariadb" for e in edges), edges
    assert any(
        e.get("target") == "ds:filesystem" and str(e["source"]).endswith("persist") for e in edges
    ), edges
