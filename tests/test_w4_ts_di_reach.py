# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-5a: TypeScript constructor-DI, abstract_method_signature, and IIFE reach."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.reach import query_reach


def test_constructor_di_abstract_method_dispatch_reach(tmp_path: Path) -> None:
    """3-hop constructor-DI + abstract_method_signature expands to concrete repository."""
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "nestjs-app"}\n')
    (src / "user.repository.ts").write_text(
        "export abstract class UserRepository {\n"
        "  abstract create(name: string): Promise<void>;\n"
        "}\n"
    )
    (src / "users.relational.repository.ts").write_text(
        "import { UserRepository } from './user.repository';\n"
        "export class UsersRelationalRepository extends UserRepository {\n"
        "  async create(name: string): Promise<void> {\n"
        "    this.persist(name);\n"
        "  }\n"
        "  private persist(name: string): void {}\n"
        "}\n"
    )
    (src / "users.service.ts").write_text(
        "import { UserRepository } from './user.repository';\n"
        "export class UsersService {\n"
        "  constructor(private readonly usersRepository: UserRepository) {}\n"
        "  async createUser(name: string): Promise<void> {\n"
        "    return this.usersRepository.create(name);\n"
        "  }\n"
        "}\n"
    )
    (src / "users.controller.ts").write_text(
        "import { Controller, Post } from '@nestjs/common';\n"
        "import { UsersService } from './users.service';\n"
        "@Controller('users')\n"
        "export class UsersController {\n"
        "  constructor(private readonly usersService: UsersService) {}\n"
        "  @Post()\n"
        "  create(): Promise<void> {\n"
        "    return this.usersService.createUser('alice');\n"
        "  }\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    run_index(
        repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(tmp_path / "docs")
    )
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        res = query_reach(
            store.conn,
            "src.users.relational.repository.UsersRelationalRepository.persist",
        )
        assert len(res["chains"]) >= 1
        chain_symbols = [
            fq
            for chain in res["chains"]
            for edge in chain["edges"]
            for fq in (edge["caller"], edge["callee"])
        ]
        assert any("UsersController.create" in s for s in chain_symbols)
        assert any("UsersService.createUser" in s for s in chain_symbols)
        assert any("UsersRelationalRepository.create" in s for s in chain_symbols)
    finally:
        store.close()


def test_per_class_this_fields_no_cross_class_collision_and_ctor_assign(
    tmp_path: Path,
) -> None:
    """Two classes in the same file with different `this.service` types do not collide."""
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "multi-cls"}\n')
    (src / "services.ts").write_text(
        "export interface Repo<T> {\n"
        "  save(item: T): void;\n"
        "}\n"
        "export class OrderService {\n"
        "  placeOrder(): void {}\n"
        "}\n"
        "export class BillingService {\n"
        "  charge(): void {}\n"
        "}\n"
        "export class SqlRepo implements Repo<string> {\n"
        "  save(item: string): void {}\n"
        "}\n"
    )
    (src / "handlers.ts").write_text(
        "import { Controller, Post } from '@nestjs/common';\n"
        "import { OrderService, BillingService, Repo } from './services';\n"
        "@Controller('orders')\n"
        "export class OrderController {\n"
        "  private readonly repo;\n"
        "  constructor(private readonly service: OrderService, repo: Repo<string> | null) {\n"
        "    this.repo = repo;\n"
        "  }\n"
        "  @Post()\n"
        "  handle(): void {\n"
        "    this.service.placeOrder();\n"
        "    this.repo?.save('x');\n"
        "  }\n"
        "}\n"
        "@Controller('billing')\n"
        "export class BillingController {\n"
        "  constructor(readonly service: BillingService) {}\n"
        "  @Post()\n"
        "  handle(): void {\n"
        "    this.service.charge();\n"
        "  }\n"
        "}\n"
    )

    cache_dir = tmp_path / "cache"
    run_index(
        repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(tmp_path / "docs")
    )
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        order_reach = query_reach(store.conn, "src.services.OrderService.placeOrder")
        assert len(order_reach["chains"]) >= 1
        order_eps = {c["entrypoint"]["route_or_trigger"] for c in order_reach["chains"]}
        assert any("/orders" in r for r in order_eps)
        assert not any("/billing" in r for r in order_eps)

        billing_reach = query_reach(store.conn, "src.services.BillingService.charge")
        assert len(billing_reach["chains"]) >= 1
        billing_eps = {c["entrypoint"]["route_or_trigger"] for c in billing_reach["chains"]}
        assert any("/billing" in r for r in billing_eps)
        assert not any("/orders" in r for r in billing_eps)

        repo_reach = query_reach(store.conn, "src.services.SqlRepo.save")
        assert len(repo_reach["chains"]) >= 1
    finally:
        store.close()


def test_async_iife_boot_caller_reach_and_no_raw_body_ref(tmp_path: Path) -> None:
    """Top-level async IIFE reaches startup calls from boot entrypoint without raw body ref."""
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "iife-boot"}\n')
    (src / "jobs.ts").write_text(
        "export function startInterval(): void {\n  tick();\n}\nexport function tick(): void {}\n"
    )
    server_file = src / "server.ts"
    server_file.write_text(
        "import { startInterval } from './jobs';\n"
        "const app = { listen: (_port: number) => {} };\n"
        "(async () => {\n"
        "  await startInterval();\n"
        "  app.listen(3000);\n"
        "})();\n"
    )

    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:iife",
        name="iife",
        language="typescript",
        root_dir=repo,
        files=[src / "jobs.ts", server_file],
    )
    res = plugin.index_unit_tier2(unit, {})
    call_fqnames = [r["symbol_fqname"] for r in res.references if r["ref_kind"] == "call"]
    assert not any("=>" in fq or "startInterval" in fq and "\n" in fq for fq in call_fqnames)
    assert not any(
        fq.startswith("async () =>") or fq.startswith("(async () =>") for fq in call_fqnames
    )

    cache_dir = tmp_path / "cache"
    run_index(
        repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(tmp_path / "docs")
    )
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        reach_res = query_reach(store.conn, "src.jobs.tick")
        assert len(reach_res["chains"]) >= 1
        ep_kinds = {c["entrypoint"]["kind"] for c in reach_res["chains"]}
        assert "main" in ep_kinds
    finally:
        store.close()


def test_optional_chaining_non_null_field_order_and_iife_catch(tmp_path: Path) -> None:
    """Optional chaining/non-null, out-of-order fields/bases, and .catch() IIFEs resolve."""
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "edge-cases"}\n')
    (src / "repo.ts").write_text(
        "export class ItemRepo {\n"
        "  save(): void {}\n"
        "  remove(): void {}\n"
        "}\n"
    )
    (src / "controller.ts").write_text(
        "import { Controller, Post } from '@nestjs/common';\n"
        "import { ItemRepo } from './repo';\n"
        "@Controller('items')\n"
        "export class ChildController extends BaseController {\n"
        "  @Post()\n"
        "  run(): void {\n"
        "    this.helper?.();\n"
        "    this.repo?.save();\n"
        "    this.strictRepo!.remove();\n"
        "  }\n"
        "  private helper(): void {}\n"
        "  private readonly strictRepo: ItemRepo;\n"
        "  constructor(strictRepo: ItemRepo) {\n"
        "    super();\n"
        "    this.strictRepo = strictRepo;\n"
        "  }\n"
        "}\n"
        "export class BaseController {\n"
        "  protected readonly repo: ItemRepo | null = null;\n"
        "}\n"
    )
    (src / "jobs.ts").write_text(
        "export function startWorker(): void {\n  work();\n}\nexport function work(): void {}\n"
    )
    server_file = src / "server.ts"
    server_file.write_text(
        "import { startWorker } from './jobs';\n"
        "const app = { listen: (_port: number) => {} };\n"
        "(async () => {\n"
        "  await startWorker();\n"
        "  app.listen(3000);\n"
        "})().catch(console.error);\n"
    )

    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:edge",
        name="edge",
        language="typescript",
        root_dir=repo,
        files=[src / "jobs.ts", server_file],
    )
    res = plugin.index_unit_tier2(unit, {})
    call_fqnames = [r["symbol_fqname"] for r in res.references if r["ref_kind"] == "call"]
    assert not any("=>" in fq or fq.startswith("(async () =>") for fq in call_fqnames)

    cache_dir = tmp_path / "cache"
    run_index(
        repo, offline=True, force_full=True, cache_dir=cache_dir, docs_dir=str(tmp_path / "docs")
    )
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    try:
        save_reach = query_reach(store.conn, "src.repo.ItemRepo.save")
        assert len(save_reach["chains"]) >= 1
        assert any(
            "/items" in c["entrypoint"]["route_or_trigger"] for c in save_reach["chains"]
        )

        remove_reach = query_reach(store.conn, "src.repo.ItemRepo.remove")
        assert len(remove_reach["chains"]) >= 1
        assert any(
            "/items" in c["entrypoint"]["route_or_trigger"] for c in remove_reach["chains"]
        )

        helper_reach = query_reach(store.conn, "src.controller.ChildController.helper")
        assert len(helper_reach["chains"]) >= 1

        work_reach = query_reach(store.conn, "src.jobs.work")
        assert len(work_reach["chains"]) >= 1
        assert any(c["entrypoint"]["kind"] == "main" for c in work_reach["chains"])
    finally:
        store.close()
