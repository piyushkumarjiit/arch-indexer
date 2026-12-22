# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-4: qualified-name fallback, TS factory object methods, and fastify.decorate."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.query import resolve_symbol
from arch_indexer.reach import query_reach


def _insert_symbol(
    store: IndexStore,
    *,
    fqname: str,
    name: str,
    file_path: str = "src/mod.py",
    language: str = "python",
    kind: str = "function",
    start_line: int = 1,
    end_line: int = 5,
) -> None:
    store.conn.execute(
        "INSERT OR IGNORE INTO files (path, language, module, sha256, line_count, tier) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (file_path, language, file_path.rsplit(".", 1)[0].replace("/", "."), "sha", 20, 2),
    )
    store.conn.execute(
        "INSERT INTO symbols "
        "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (fqname, name, kind, file_path, start_line, end_line, "body"),
    )


def test_resolve_symbol_leading_root_strip(tmp_path: Path) -> None:
    """Qualified names with an extra leading package root resolve when unique."""
    store = IndexStore(tmp_path / "index.db")
    try:
        _insert_symbol(store, fqname="api.auth.login", name="login", file_path="api/auth.py")
        store.conn.commit()

        res = resolve_symbol(store.conn, "archivebox.api.auth.login")
        assert res.fqnames == ["api.auth.login"]
        assert res.match_kind == "qualified_fallback"

        res2 = resolve_symbol(store.conn, "archivebox.v1.api.auth.login")
        assert res2.fqnames == ["api.auth.login"]
        assert res2.match_kind == "qualified_fallback"
    finally:
        store.close()


def test_resolve_symbol_intermediate_elision_and_underscore_safety(tmp_path: Path) -> None:
    """Intermediate folder/namespace elision works and treats '_' literally."""
    store = IndexStore(tmp_path / "index.db")
    try:
        _insert_symbol(
            store,
            fqname="gaseous_server.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="Classes/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        _insert_symbol(
            store,
            fqname="gaseousXserver.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="Other/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        _insert_symbol(
            store,
            fqname="other.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="Third/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        store.conn.commit()

        res = resolve_symbol(store.conn, "gaseous_server.Classes.GameLibrary.AddLibrary")
        assert res.fqnames == ["gaseous_server.GameLibrary.AddLibrary"]
        assert res.match_kind == "qualified_fallback"

        # Underscore must not act as a SQL LIKE single-char wildcard.
        res_no_match = resolve_symbol(
            store.conn, "gaseous_server_other.Classes.GameLibrary.AddLibrary"
        )
        assert res_no_match.fqnames == []
        assert res_no_match.match_kind == "none"
    finally:
        store.close()


def test_resolve_symbol_underscore_does_not_match_wildcard_char(tmp_path: Path) -> None:
    """Querying with '_' must not match a symbol that has 'X' in that position."""
    store = IndexStore(tmp_path / "index.db")
    try:
        _insert_symbol(
            store,
            fqname="gaseousXserver.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="Other/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        _insert_symbol(
            store,
            fqname="other.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="Third/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        store.conn.commit()

        res = resolve_symbol(store.conn, "gaseous_server.Classes.GameLibrary.AddLibrary")
        assert res.fqnames == []
        assert res.match_kind == "none"
    finally:
        store.close()


def test_resolve_symbol_qualified_fallback_rejects_ambiguity(tmp_path: Path) -> None:
    """Ambiguous Pass A or Pass B matches must return match_kind='none' without widening."""
    store = IndexStore(tmp_path / "index.db")
    try:
        # Pass A ambiguity: two candidates share suffix api.auth.login
        _insert_symbol(store, fqname="pkg1.api.auth.login", name="login", file_path="pkg1/auth.py")
        _insert_symbol(store, fqname="pkg2.api.auth.login", name="login", file_path="pkg2/auth.py")
        # Pass B ambiguity: two candidates share gaseous_server.*.GameLibrary.AddLibrary
        _insert_symbol(
            store,
            fqname="gaseous_server.V1.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="V1/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        _insert_symbol(
            store,
            fqname="gaseous_server.V2.GameLibrary.AddLibrary",
            name="AddLibrary",
            file_path="V2/GameLibrary.cs",
            language="c_sharp",
            kind="method",
        )
        store.conn.commit()

        res_a = resolve_symbol(store.conn, "archivebox.api.auth.login")
        assert res_a.fqnames == []
        assert res_a.match_kind == "none"

        res_b = resolve_symbol(store.conn, "gaseous_server.Classes.GameLibrary.AddLibrary")
        assert res_b.fqnames == []
        assert res_b.match_kind == "none"
    finally:
        store.close()


def test_ts_factory_object_methods_and_fastify_decorate_reach(tmp_path: Path) -> None:
    """Factory-returned object methods and fastify.decorate/destructured calls reach routes."""
    repo = tmp_path / "repo"
    (repo / "src" / "repositories").mkdir(parents=True)
    (repo / "src" / "lib").mkdir(parents=True)
    (repo / "src" / "plugins").mkdir(parents=True)
    (repo / "src" / "routes").mkdir(parents=True)

    (repo / "package.json").write_text(
        '{"name": "fastify-app", "dependencies": {"fastify": "^4.0.0"}}\n'
    )
    (repo / "src" / "repositories" / "tasks.ts").write_text(
        "export function createRepository(fastify: any) {\n"
        "  return {\n"
        "    async getAll() {\n"
        "      return [];\n"
        "    },\n"
        "    create: async (data: any) => data,\n"
        "  };\n"
        "}\n"
    )
    (repo / "src" / "lib" / "fileManager.ts").write_text(
        "export const createFileManager = (fastify: any) => ({\n"
        "  upload(file: any) {\n"
        "    return file;\n"
        "  },\n"
        "  remove: function (id: string) {\n"
        "    return id;\n"
        "  },\n"
        "});\n"
    )
    (repo / "src" / "plugins" / "di.ts").write_text(
        "import fp from 'fastify-plugin';\n"
        "import { createRepository } from '../repositories/tasks';\n"
        "import { createFileManager } from '../lib/fileManager';\n"
        "\n"
        "export default fp(async (fastify: any) => {\n"
        "  fastify.decorate('tasksRepository', createRepository(fastify));\n"
        "  fastify.decorate('fileManager', createFileManager(fastify));\n"
        "});\n"
    )
    (repo / "src" / "routes" / "tasks.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function tasksRoutes(fastify: FastifyInstance) {\n"
        "  fastify.get('/tasks', async () => {\n"
        "    return fastify.tasksRepository.getAll();\n"
        "  });\n"
        "\n"
        "  const { fileManager } = fastify;\n"
        "  fastify.post('/upload', async (request) => {\n"
        "    return fileManager.upload(request);\n"
        "  });\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    docs_dir = tmp_path / "docs"
    rc = run_index(repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(docs_dir))
    assert rc in (0, 2)

    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        sym_fqnames = {
            row["fqname"]: row["kind"]
            for row in store.conn.execute("SELECT fqname, kind FROM symbols").fetchall()
        }
        assert sym_fqnames.get("src.repositories.tasks.createRepository.getAll") == "method"
        assert sym_fqnames.get("src.repositories.tasks.createRepository.create") == "method"
        assert sym_fqnames.get("src.lib.fileManager.createFileManager.upload") == "method"
        assert sym_fqnames.get("src.lib.fileManager.createFileManager.remove") == "method"

        reach_get = query_reach(store.conn, "src.repositories.tasks.createRepository.getAll")
        assert any(
            ch["entrypoint"]["route_or_trigger"] == "/tasks" and ch["entrypoint"]["method"] == "GET"
            for ch in reach_get["chains"]
        )

        reach_upload = query_reach(store.conn, "src.lib.fileManager.createFileManager.upload")
        assert any(
            ch["entrypoint"]["route_or_trigger"] == "/upload"
            and ch["entrypoint"]["method"] == "POST"
            for ch in reach_upload["chains"]
        )
    finally:
        store.close()


def test_ts_fastify_interface_return_type_reach(tmp_path: Path) -> None:
    """FastifyInstance interface ReturnType<typeof factoryFn> resolves decorated calls."""
    repo = tmp_path / "repo"
    (repo / "src" / "services").mkdir(parents=True)
    (repo / "src" / "routes").mkdir(parents=True)

    (repo / "package.json").write_text(
        '{"name": "fastify-types", "dependencies": {"fastify": "^4.0.0"}}\n'
    )
    (repo / "src" / "services" / "metrics.ts").write_text(
        "export function createMetrics() {\n"
        "  return {\n"
        "    record(name: string) {\n"
        "      return name;\n"
        "    },\n"
        "  };\n"
        "}\n"
    )
    (repo / "src" / "types.ts").write_text(
        "import type { createMetrics } from './services/metrics';\n"
        "declare module 'fastify' {\n"
        "  interface FastifyInstance {\n"
        "    metricsSvc: ReturnType<typeof createMetrics>;\n"
        "  }\n"
        "}\n"
    )
    (repo / "src" / "routes" / "ping.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "export default async function pingRoutes(app: FastifyInstance) {\n"
        "  app.get('/ping', async () => {\n"
        "    return app.metricsSvc.record('ping');\n"
        "  });\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    docs_dir = tmp_path / "docs"
    rc = run_index(repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(docs_dir))
    assert rc in (0, 2)

    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        reach = query_reach(store.conn, "src.services.metrics.createMetrics.record")
        assert any(
            ch["entrypoint"]["route_or_trigger"] == "/ping" and ch["entrypoint"]["method"] == "GET"
            for ch in reach["chains"]
        )
    finally:
        store.close()


def test_ts_fastify_decorate_test_file_does_not_overwrite_prod(tmp_path: Path) -> None:
    """Test-file fastify.decorate mocks must not overwrite production factory mappings."""
    repo = tmp_path / "repo"
    (repo / "src" / "repositories").mkdir(parents=True)
    (repo / "src" / "plugins").mkdir(parents=True)
    (repo / "src" / "routes").mkdir(parents=True)
    (repo / "test" / "routes").mkdir(parents=True)

    (repo / "package.json").write_text(
        '{"name": "fastify-app", "dependencies": {"fastify": "^4.0.0"}}\n'
    )
    (repo / "src" / "repositories" / "tasks.ts").write_text(
        "export function createRepository() {\n"
        "  return {\n"
        "    async getAll() {\n"
        "      return [];\n"
        "    },\n"
        "  };\n"
        "}\n"
    )
    (repo / "src" / "plugins" / "di.ts").write_text(
        "import fp from 'fastify-plugin';\n"
        "import { createRepository } from '../repositories/tasks';\n"
        "export default fp(async (fastify: any) => {\n"
        "  fastify.decorate('tasksRepository', createRepository());\n"
        "});\n"
    )
    (repo / "src" / "routes" / "tasks.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "export default async function tasksRoutes(fastify: FastifyInstance) {\n"
        "  fastify.get('/tasks', async () => {\n"
        "    return fastify.tasksRepository.getAll();\n"
        "  });\n"
        "}\n"
    )
    (repo / "test" / "routes" / "tasks.test.ts").write_text(
        "function createMockRepository() {\n"
        "  return {\n"
        "    async getAll() {\n"
        "      return ['mock'];\n"
        "    },\n"
        "  };\n"
        "}\n"
        "export function setupTest(fastify: any) {\n"
        "  fastify.decorate('tasksRepository', createMockRepository());\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    docs_dir = tmp_path / "docs"
    rc = run_index(repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(docs_dir))
    assert rc in (0, 2)

    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        reach = query_reach(store.conn, "src.repositories.tasks.createRepository.getAll")
        assert any(
            ch["entrypoint"]["route_or_trigger"] == "/tasks" and ch["entrypoint"]["method"] == "GET"
            for ch in reach["chains"]
        )
    finally:
        store.close()
