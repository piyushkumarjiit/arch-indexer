# SPDX-License-Identifier: FSL-1.1-ALv2
"""Performance and size-guard tests for ``arch_indexer.core.boundaries`` (S0-1)."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.core.boundaries import _repository_stores


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)


def _generate_large_java_file(class_count: int, pad_chars: int) -> str:
    padding = " // " + ("x" * pad_chars)
    parts = ["package org.example.generated;\n", "public final class BigHolder {\n"]
    for i in range(class_count):
        parts.append(
            f"    public static class GeneratedType{i:04d} {{{padding}\n"
            f"        public int field{i};\n"
            "    }\n"
        )
    parts.append("}\n")
    return "".join(parts)


def test_large_java_file_over_guard_indexes_fast_and_emits_file_scan_skipped(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    java_dir = repo / "src" / "main" / "java" / "org" / "example" / "generated"
    java_dir.mkdir(parents=True)
    java_file = java_dir / "BigHolder.java"
    # 2,000 classes, ~2.5 MB (> 2 MiB guard).
    content = _generate_large_java_file(class_count=2000, pad_chars=1150)
    assert len(content.encode("utf-8")) > 2 * 1024 * 1024
    java_file.write_text(content, encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    cache = tmp_path / "cache"
    t0 = time.monotonic()
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    elapsed = time.monotonic() - t0

    assert rc in (0, 2)
    assert elapsed < 10.0, f"indexing took {elapsed:.2f}s (expected <10s)"

    graph_path = repo / "docs" / "graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    diags = graph.get("coverage_diagnostics", [])
    skipped = [d for d in diags if d.get("reason") == "file_scan_skipped"]
    assert len(skipped) == 1
    assert skipped[0]["file"] == "src/main/java/org/example/generated/BigHolder.java"
    assert skipped[0]["size_bytes"] > 2 * 1024 * 1024
    assert skipped[0]["limit_bytes"] == 2 * 1024 * 1024


def test_repository_stores_linear_under_size_guard(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    # 2,000 classes under 2 MiB (~1.5 MB) to exercise the linear header scan directly.
    content = _generate_large_java_file(class_count=2000, pad_chars=650)
    content += (
        '\n@Entity\n@Table(name = "item_vectors")\n'
        "public class VectorItem {}\n"
        "public interface VectorRepo extends JpaRepository<VectorItem, String> {}\n"
    )
    assert len(content.encode("utf-8")) < 2 * 1024 * 1024
    (src_dir / "GeneratedBundle.java").write_text(content, encoding="utf-8")
    (src_dir / "Service.java").write_text(
        "public class Service { void run() {} }\n", encoding="utf-8"
    )
    (src_dir / "V1__init.sql").write_text(
        "CREATE TABLE item_vectors (id uuid PRIMARY KEY, embedding vector(768) NOT NULL);\n",
        encoding="utf-8",
    )

    symbol_rows = [
        {
            "fqname": f"org.example.generated.GeneratedType{i:04d}",
            "name": f"GeneratedType{i:04d}",
            "kind": "class",
            "file_path": "src/GeneratedBundle.java",
            "start_line": i + 3,
            "end_line": i + 3,
        }
        for i in range(2000)
    ]
    symbol_rows.extend(
        [
            {
                "fqname": "org.example.generated.VectorItem",
                "name": "VectorItem",
                "kind": "class",
                "file_path": "src/GeneratedBundle.java",
                "start_line": 2005,
                "end_line": 2005,
            },
            {
                "fqname": "org.example.generated.VectorRepo",
                "name": "VectorRepo",
                "kind": "interface",
                "file_path": "src/GeneratedBundle.java",
                "start_line": 2006,
                "end_line": 2006,
            },
            {
                "fqname": "org.example.Service.run",
                "name": "run",
                "kind": "method",
                "file_path": "src/Service.java",
                "start_line": 1,
                "end_line": 1,
            },
        ]
    )
    symbols_by_fqname = {s["fqname"]: s for s in symbol_rows}
    symbols_by_file = {
        "src/GeneratedBundle.java": symbol_rows[:-1],
        "src/Service.java": [symbol_rows[-1]],
    }
    symbol_relations = [
        {
            "kind": "extends",
            "source_fqname": "org.example.generated.VectorRepo",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
        }
    ]
    ref_rows = [
        {
            "symbol_fqname": "org.example.generated.VectorRepo.findById",
            "file_path": "src/Service.java",
            "line": 1,
            "col": 0,
            "ref_kind": "call",
        }
    ]
    infra_rows = [{"kind": "sql_migration", "file_path": "src/V1__init.sql"}]
    boundaries: dict[str, dict[str, object]] = {}
    skipped_files: list[dict[str, object]] = []

    t0 = time.monotonic()
    candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        symbol_relations,
        ref_rows,
        infra_rows,
        repo=tmp_path,
        rules=None,
        eco_by_file={"src/GeneratedBundle.java": "maven", "src/Service.java": "maven"},
        boundaries=boundaries,
        skipped_files=skipped_files,
    )
    elapsed = time.monotonic() - t0

    assert elapsed < 2.0, f"_repository_stores took {elapsed:.2f}s (expected <2s)"
    assert skipped_files == []
    assert "ds:jpa" in boundaries
    assert "ds:pgvector" in boundaries
    assert {c["target"] for c in candidates} == {"ds:jpa", "ds:pgvector"}


def test_repository_stores_skips_file_over_2mib_and_records_once(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    big_file = src_dir / "HugeEntity.java"
    big_file.write_text("public class HugeEntity {}\n" + ("// pad\n" * 350_000), encoding="utf-8")
    file_size = big_file.stat().st_size
    assert file_size > 2 * 1024 * 1024

    sym = {
        "fqname": "org.example.HugeEntity",
        "name": "HugeEntity",
        "kind": "class",
        "file_path": "src/HugeEntity.java",
        "start_line": 1,
        "end_line": 1,
    }
    boundaries: dict[str, dict[str, object]] = {}
    skipped_files: list[dict[str, object]] = []
    candidates = _repository_stores(
        [sym],
        {sym["fqname"]: sym},
        {"src/HugeEntity.java": [sym]},
        [],
        [],
        [{"kind": "sql_migration", "file_path": "src/HugeEntity.java"}],
        repo=tmp_path,
        rules=None,
        eco_by_file={"src/HugeEntity.java": "maven"},
        boundaries=boundaries,
        skipped_files=skipped_files,
    )
    assert candidates == []
    assert skipped_files == [
        {
            "reason": "file_scan_skipped",
            "file": "src/HugeEntity.java",
            "size_bytes": file_size,
            "limit_bytes": 2 * 1024 * 1024,
            "phase": "repository_stores",
        }
    ]


def test_repository_stores_does_not_swallow_headers_across_comments_or_bodyless_decls(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "VectorItem.java").write_text(
        '@Entity\n@Table(name = "item_vectors")\npublic class VectorItem {}\n',
        encoding="utf-8",
    )
    (src_dir / "VectorRepo.java").write_text(
        "/** JPA repository interface for storing VectorItem entities. */\n"
        "public interface VectorRepo extends JpaRepository<VectorItem, String> {\n}\n",
        encoding="utf-8",
    )
    (src_dir / "KotlinRepos.kt").write_text(
        '@Entity\n@Table(name = "item_vectors")\n'
        "class KtVectorItem(val id: String)\n"
        "interface KtVectorRepo : JpaRepository<KtVectorItem, String>\n",
        encoding="utf-8",
    )
    (src_dir / "Service.java").write_text(
        "public class Service { void run() {} }\n", encoding="utf-8"
    )
    (src_dir / "V1__init.sql").write_text(
        "CREATE TABLE item_vectors (id uuid PRIMARY KEY, embedding vector(768) NOT NULL);\n",
        encoding="utf-8",
    )

    symbol_rows = [
        {
            "fqname": "org.example.VectorItem",
            "name": "VectorItem",
            "kind": "class",
            "file_path": "src/VectorItem.java",
            "start_line": 3,
            "end_line": 3,
        },
        {
            "fqname": "org.example.VectorRepo",
            "name": "VectorRepo",
            "kind": "interface",
            "file_path": "src/VectorRepo.java",
            "start_line": 2,
            "end_line": 3,
        },
        {
            "fqname": "org.example.KtVectorItem",
            "name": "KtVectorItem",
            "kind": "class",
            "file_path": "src/KotlinRepos.kt",
            "start_line": 3,
            "end_line": 3,
        },
        {
            "fqname": "org.example.KtVectorRepo",
            "name": "KtVectorRepo",
            "kind": "interface",
            "file_path": "src/KotlinRepos.kt",
            "start_line": 4,
            "end_line": 4,
        },
        {
            "fqname": "org.example.Service.run",
            "name": "run",
            "kind": "method",
            "file_path": "src/Service.java",
            "start_line": 1,
            "end_line": 1,
        },
    ]
    symbols_by_fqname = {s["fqname"]: s for s in symbol_rows}
    symbols_by_file = {
        "src/VectorItem.java": [symbol_rows[0]],
        "src/VectorRepo.java": [symbol_rows[1]],
        "src/KotlinRepos.kt": [symbol_rows[2], symbol_rows[3]],
        "src/Service.java": [symbol_rows[4]],
    }
    symbol_relations = [
        {
            "kind": "extends",
            "source_fqname": "org.example.VectorRepo",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
        },
        {
            "kind": "extends",
            "source_fqname": "org.example.KtVectorRepo",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
        },
    ]
    ref_rows = [
        {
            "symbol_fqname": "org.example.VectorRepo.findById",
            "file_path": "src/Service.java",
            "line": 1,
            "col": 0,
            "ref_kind": "call",
        },
        {
            "symbol_fqname": "org.example.KtVectorRepo.findById",
            "file_path": "src/Service.java",
            "line": 1,
            "col": 0,
            "ref_kind": "call",
        },
    ]
    boundaries: dict[str, dict[str, object]] = {}
    candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        symbol_relations,
        ref_rows,
        [{"kind": "sql_migration", "file_path": "src/V1__init.sql"}],
        repo=tmp_path,
        rules=None,
        eco_by_file={
            "src/VectorItem.java": "maven",
            "src/VectorRepo.java": "maven",
            "src/KotlinRepos.kt": "maven",
            "src/Service.java": "maven",
        },
        boundaries=boundaries,
    )
    assert "ds:jpa" in boundaries
    assert "ds:pgvector" in boundaries
    pgvector_tokens = {c["token"] for c in candidates if c["target"] == "ds:pgvector"}
    assert pgvector_tokens == {
        "org.example.VectorRepo.findById",
        "org.example.KtVectorRepo.findById",
    }


def test_index_stderr_warning_formats_file_scan_skipped_and_preserves_framework(
    tmp_path: Path, capsys: object
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "package.json").write_text(
        '{"name": "web", "dependencies": {"next": "14.0.0"}}\n', encoding="utf-8"
    )
    (repo / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    java_file = repo / "BigHolder.java"
    content = _generate_large_java_file(class_count=2000, pad_chars=1150)
    file_size = len(content.encode("utf-8"))
    assert file_size > 2 * 1024 * 1024
    java_file.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    err = capsys.readouterr().err
    assert "Warning: typescript:root: framework_detected_no_routes (nextjs)\n" in err
    assert (
        f"Warning: java:root: file_scan_skipped (repository_stores: BigHolder.java, "
        f"{file_size} bytes)\n"
    ) in err
    assert "(None)" not in err


def test_query_coverage_text_formats_file_scan_skipped_and_preserves_framework(
    tmp_path: Path, capsys: object
) -> None:
    repo = tmp_path / "repo"
    docs_dir = repo / "docs"
    docs_dir.mkdir(parents=True)
    graph = {
        "schema_version": "1.0",
        "coverage_diagnostics": [
            {
                "unit_id": "typescript:web",
                "reason": "framework_detected_no_routes",
                "framework": "nextjs",
                "manifest_evidence": {"file": "web/package.json", "line": 67},
                "candidate_route_files": [],
            },
            {
                "unit_id": "java:api",
                "reason": "file_scan_skipped",
                "file": "api/TdApi.java",
                "size_bytes": 4878298,
                "limit_bytes": 2097152,
                "phase": "repository_stores",
            },
        ],
    }
    (docs_dir / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    capsys.readouterr()

    rc = main(["query", str(repo), "coverage"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out == (
        "typescript:web\tframework_detected_no_routes\tnextjs\tweb/package.json:67\n"
        "java:api\tfile_scan_skipped\trepository_stores\tapi/TdApi.java (4878298 bytes)\n"
    )


def test_ai_audit_limitations_formats_file_scan_skipped_and_preserves_framework(
    tmp_path: Path,
) -> None:
    from arch_indexer.checks.ai_audit import run_ai_audit

    repo = tmp_path / "repo"
    repo.mkdir()
    graph = {
        "nodes": [],
        "edges": [],
        "files": [],
        "coverage_diagnostics": [
            {
                "unit_id": "typescript:web",
                "reason": "framework_detected_no_routes",
                "framework": "nextjs",
                "manifest_evidence": {"file": "web/package.json", "line": 67},
            },
            {
                "unit_id": "java:api",
                "reason": "file_scan_skipped",
                "file": "api/TdApi.java",
                "size_bytes": 4878298,
                "limit_bytes": 2097152,
                "phase": "repository_stores",
            },
        ],
    }
    audit = run_ai_audit(graph, repo, cache_dir=tmp_path / "cache")
    assert "typescript:web: framework_detected_no_routes (nextjs)" in audit["limitations"]
    assert (
        "java:api: file_scan_skipped (repository_stores: api/TdApi.java, 4878298 bytes)"
        in audit["limitations"]
    )


def test_pr_check_render_coverage_table_formats_file_scan_skipped_and_preserves_framework() -> None:
    from arch_indexer.checks.pr_check_render import _format_coverage_warnings

    lines = _format_coverage_warnings(
        [
            {
                "unit_id": "typescript:web",
                "reason": "framework_detected_no_routes",
                "framework": "nextjs",
                "manifest_evidence": {"file": "web/package.json", "line": 67},
            },
            {
                "unit_id": "java:api",
                "reason": "file_scan_skipped",
                "file": "api/TdApi.java",
                "size_bytes": 4878298,
                "limit_bytes": 2097152,
                "phase": "repository_stores",
            },
        ]
    )
    rendered = "\n".join(lines)
    assert (
        "| `typescript:web` | nextjs | `framework_detected_no_routes` | `web/package.json:67` |"
        in rendered
    )
    expected_skip_row = (
        "| `java:api` | repository_stores | `file_scan_skipped` "
        "| `api/TdApi.java` (4878298 bytes) |"
    )
    assert expected_skip_row in rendered


def test_arch_map_compact_formats_file_scan_skipped_and_preserves_framework(
    tmp_path: Path,
) -> None:
    from arch_indexer.arch_map import build_arch_map
    from arch_indexer.core.store import IndexStore

    store = IndexStore(tmp_path / "index.db")
    try:
        graph = {
            "coverage_diagnostics": [
                {
                    "unit_id": "typescript:web",
                    "reason": "framework_detected_no_routes",
                    "framework": "nextjs",
                    "manifest_evidence": {"file": "web/package.json", "line": 67},
                },
                {
                    "unit_id": "java:api",
                    "reason": "file_scan_skipped",
                    "file": "api/TdApi.java",
                    "size_bytes": 4878298,
                    "limit_bytes": 2097152,
                    "phase": "repository_stores",
                },
            ],
        }
        res = build_arch_map(store.conn, repo_root=tmp_path, graph=graph, fmt="compact")
    finally:
        store.close()

    map_text = res["map_text"]
    assert (
        "! coverage_warnings=2: "
        "typescript:web:framework_detected_no_routes(nextjs), "
        "java:api:file_scan_skipped(repository_stores:api/TdApi.java)"
    ) in map_text
    assert "(?)" not in map_text


def test_bench_score_silent_miss_ignores_file_scan_skipped(tmp_path: Path) -> None:
    from arch_indexer.bench.score import score_repo
    from arch_indexer.core.store import IndexStore

    db_path = tmp_path / "index.db"
    IndexStore(db_path).close()

    key_data = {
        "http_routes": [
            {"id": "RT-0", "method": "GET", "path": "/api/items", "handler_symbol": "listItems"},
            {"id": "RT-1", "method": "POST", "path": "/api/items", "handler_symbol": "createItem"},
        ]
    }
    skip_diag = {
        "unit_id": "java:api",
        "reason": "file_scan_skipped",
        "file": "api/TdApi.java",
        "size_bytes": 4878298,
        "limit_bytes": 2097152,
        "phase": "repository_stores",
    }
    res_skip_only = score_repo(
        key_data,
        graph={"files": [], "nodes": [], "edges": [], "coverage_diagnostics": [skip_diag]},
        db_path=db_path,
    )
    assert res_skip_only["silent_miss"] is True

    fw_diag = {
        "unit_id": "java:api",
        "reason": "unsupported_framework",
        "framework": "vertx-web",
    }
    res_with_fw = score_repo(
        key_data,
        graph={
            "files": [],
            "nodes": [],
            "edges": [],
            "coverage_diagnostics": [skip_diag, fw_diag],
        },
        db_path=db_path,
    )
    assert res_with_fw["silent_miss"] is False
