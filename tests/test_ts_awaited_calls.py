from __future__ import annotations

from pathlib import Path

from arch_indexer.callgraph import build_call_graph
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def test_awaited_generic_and_plain_calls_record_caller_edges(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "ts-await-test"}\n', encoding="utf-8")
    (repo / "src" / "api.ts").write_text(
        "export async function apiRequest<T>(path: string): Promise<T> {\n"
        "  return {} as T;\n"
        "}\n"
        "export async function notifyAudit(action: string): Promise<void> {}\n",
        encoding="utf-8",
    )
    (repo / "src" / "service.ts").write_text(
        "import { apiRequest, notifyAudit } from './api';\n"
        "export interface UserDto { id: string; }\n"
        "export async function loadUser(): Promise<UserDto> {\n"
        "  await notifyAudit('load');\n"
        "  return await apiRequest<UserDto>('/api/v1/users/me');\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        cg = build_call_graph(store.conn)

    callees = {edge.callee for edge in cg.forward.get("src.service.loadUser", set())}
    assert "src.api.notifyAudit" in callees
    assert "src.api.apiRequest" in callees
    assert "await apiRequest" not in callees
