# SPDX-License-Identifier: FSL-1.1-ALv2
"""Chained TS receivers (``root.member.method()``) are typed by their root only for
client/connection handles, real method calls, and non-generic methods.

Oracle: the package APIs themselves. ``pg.DatabaseError``, ``fs.Stats``, AWS SDK
command objects, TypeORM ``EntityMetadata`` and migration records are plain values;
reading their fields or calling string/array/date helpers on them performs no
data-store I/O. ``QueryRunner.manager.find`` and ``PrismaClient.<model>.findMany``
do query the database (TypeORM and Prisma docs).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.indexer import run_index


def _write_ts_repo(dest: Path, deps: dict[str, str], header: str, body: str) -> None:
    dest.mkdir()
    (dest / "package.json").write_text(
        json.dumps({"name": "chain-app", "dependencies": {"express": "^4.18.0", **deps}}),
        encoding="utf-8",
    )
    (dest / "server.ts").write_text(
        'import express from "express";\n'
        f"{header}\n\n"
        "const app = express();\n\n"
        f"{body}\n\n"
        'app.get("/items", (req: any, res: any) => {\n'
        "  res.json(handle(req.body));\n"
        "});\n",
        encoding="utf-8",
    )


def _handle_evidence(repo: Path, cache: Path) -> dict[str, set[int]]:
    """Index ``repo`` and map each data store to the ``handle`` body lines cited as its
    evidence in the generated ``docs/graph.json`` (imports and manifests excluded)."""
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    src_lines = (repo / "server.ts").read_text(encoding="utf-8").splitlines()
    start = next(i for i, ln in enumerate(src_lines, 1) if ln.startswith("function handle"))
    end = next(i for i, ln in enumerate(src_lines, 1) if i > start and ln == "}")
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    cited: dict[str, set[int]] = {}
    for ds in graph.get("data_stores", []):
        for ev in ds.get("evidence") or ():
            path, _, ln = str(ev).rpartition(":")
            if path == "server.ts" and ln.isdigit() and start < int(ln) < end:
                cited.setdefault(str(ds["id"]), set()).add(int(ln))
    return cited


_FALSE_CASES = {
    "pg_error_fields": (
        {"pg": "^8.11.0"},
        'import { DatabaseError } from "pg";',
        "function handle(pgError: DatabaseError) {\n"
        '  const transient = pgError.code?.startsWith("08");\n'
        "  return { transient, message: pgError.message };\n"
        "}",
    ),
    "migration_record_fields": (
        {"postgres-migrations": "^5.3.0"},
        'import { Migration } from "postgres-migrations";',
        "function handle(migration: Migration) {\n"
        '  const hasDrop = migration.sql.includes("DROP");\n'
        "  return { hasDrop, sql: migration.sql, contents: migration.contents };\n"
        "}",
    ),
    "fs_stats_fields": (
        {},
        'import { Stats } from "fs";',
        "function handle(stats: Stats) {\n"
        "  return stats.mtimeMs.toString(16) + stats.size.toString(16);\n"
        "}",
    ),
    "s3_command_and_middleware": (
        {"@aws-sdk/client-s3": "^3.400.0"},
        'import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";',
        "function handle(command: GetObjectCommand, client: S3Client) {\n"
        "  const since = command.IfModifiedSince?.toISOString();\n"
        '  client.middlewareStack.add((next: any) => next, { step: "build" });\n'
        '  client.middlewareStack.remove("tag");\n'
        "  return since;\n"
        "}",
    ),
    "typeorm_entity_metadata": (
        {"typeorm": "^0.3.17"},
        'import { EntityMetadata } from "typeorm";',
        "function handle(entity: EntityMetadata) {\n"
        "  return new Map(entity.columns.map((c: any) => [c.propertyName, c]));\n"
        "}",
    ),
}


@pytest.mark.parametrize("case", sorted(_FALSE_CASES))
def test_chained_non_client_receivers_record_no_data_store(tmp_path: Path, case: str) -> None:
    deps, header, body = _FALSE_CASES[case]
    repo = tmp_path / case
    _write_ts_repo(repo, deps, header, body)
    assert _handle_evidence(repo, tmp_path / f"{case}_cache") == {}


def test_chained_typeorm_query_runner_manager_call_keeps_data_store(tmp_path: Path) -> None:
    repo = tmp_path / "typeorm_qr"
    _write_ts_repo(
        repo,
        {"typeorm": "^0.3.17"},
        'import { QueryRunner } from "typeorm";\nclass User {}',
        "function handle(queryRunner: QueryRunner) {\n"
        "  return queryRunner.manager.find(User, {});\n"
        "}",
    )
    assert _handle_evidence(repo, tmp_path / "typeorm_qr_cache") == {"ds:typeorm": {8}}


def test_chained_prisma_client_model_call_keeps_data_store(tmp_path: Path) -> None:
    repo = tmp_path / "prisma_store"
    _write_ts_repo(
        repo,
        {"@prisma/client": "^5.0.0"},
        'import { PrismaClient } from "@prisma/client";\nconst store = new PrismaClient();',
        "function handle(_body: unknown) {\n  return store.user.findMany();\n}",
    )
    assert _handle_evidence(repo, tmp_path / "prisma_store_cache") == {"ds:prisma": {8}}
