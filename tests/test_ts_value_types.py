"""Tests for TypeScript declared value-type call resolution, PR 4, and api_hash incremental."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import patch

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts_unit(tmp_path: Path, files: dict[str, str]):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    unit = IndexUnit(
        unit_id="typescript:test",
        name="test",
        language="typescript",
        root_dir=tmp_path,
        files=[tmp_path / rel for rel in files],
    )
    return TypeScriptPlugin().index_unit_tier2(unit)


def _calls_for(res, rel_path: str) -> list[str]:
    return [
        r["symbol_fqname"]
        for r in res.references
        if r["file_path"] == rel_path and r["ref_kind"] == "call"
    ]


_COMMON_CLASSES = (
    "export class A { run(): void {} }\n"
    "export class B { run(): void {} }\n"
    "export class Child extends A { run(): void {} }\n"
)


def test_pr1_declared_type_shapes_positive(tmp_path: Path) -> None:
    files = {
        "src/models.ts": (
            "export class BaseRepo {\n"
            "  save(): void {}\n"
            "}\n"
            "export class UserRepo extends BaseRepo {\n"
            "  find(id: string): UserRepo { return this; }\n"
            "}\n"
            "export class Service {\n"
            "  constructor(private readonly repo: UserRepo) {}\n"
            "  get getterRepo(): UserRepo { return this.repo; }\n"
            "  async getAsyncRepo(): Promise<UserRepo> { return this.repo; }\n"
            "  async work(paramRepo: UserRepo): Promise<void> {\n"
            "    paramRepo.save();\n"
            "    this.repo.find('1').save();\n"
            "    this.getterRepo.save();\n"
            "    const awaited = await this.getAsyncRepo();\n"
            "    awaited.save();\n"
            "    const created = new UserRepo();\n"
            "    created.save();\n"
            "    const typedLocal: UserRepo = created;\n"
            "    typedLocal.save();\n"
            "  }\n"
            "}\n"
            "export const globalRepo: UserRepo = new UserRepo();\n"
        ),
        "src/consumer.ts": (
            "import { globalRepo } from './models';\n"
            "export function useModuleValue(): void {\n"
            "  globalRepo.save();\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True

    model_calls = _calls_for(res, "src/models.ts")
    assert model_calls.count("src.models.BaseRepo.save") == 6
    assert "src.models.UserRepo.find" in model_calls
    assert "src.models.Service.getAsyncRepo" in model_calls

    consumer_calls = _calls_for(res, "src/consumer.ts")
    assert consumer_calls == ["src.models.BaseRepo.save"]


def test_section6_lookalikes_stay_unresolved_or_exact(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES,
        "src/cases.ts": (
            "import { A, B, Child } from './types';\n"
            "import { Ext } from 'external-pkg';\n"
            "function over(x: string): A;\n"
            "function over(x: number): B;\n"
            "function over(x: string | number): A | B { return new A(); }\n"
            "export function unionParam(v: A | B) { v.run(); }\n"
            "export function anyParam(v: any) { v.run(); }\n"
            "export function genericParam<T>(v: T) { (v as any); }\n"
            "export function typeParamNamedA<A>(v: A) {\n"
            "  (v as unknown as { run(): void }).run();\n"
            "}\n"
            "export function narrowedInstanceof(v: A) {\n"
            "  if (v instanceof Child) { v.run(); }\n"
            "}\n"
            "export function overloadedCall() {\n"
            "  const v = over('x');\n"
            "  v.run();\n"
            "}\n"
            "export function reassignedLet(flag: boolean) {\n"
            "  let v = new A();\n"
            "  if (flag) { v = new Child(); }\n"
            "  v.run();\n"
            "}\n"
            "export function ternaryExpr(flag: boolean) {\n"
            "  const v = flag ? new A() : new B();\n"
            "  v.run();\n"
            "}\n"
            "export function innerBlockShadow(v: A) {\n"
            "  { const v = new B(); v.run(); }\n"
            "}\n"
            "export function innerCallbackShadow(v: A, xs: any[]) {\n"
            "  xs.forEach((v: any) => v.run());\n"
            "}\n"
            "export class Holder {\n"
            "  dep: A = new A();\n"
            "  objMethod() {\n"
            "    return { dep: new B(), m() { this.dep.run(); } };\n"
            "  }\n"
            "  nestedFn() {\n"
            "    return function () { this.dep.run(); };\n"
            "  }\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/cases.ts")
    # Only innerBlockShadow resolves to B.run.
    assert "src.types.A.run" not in calls
    assert "src.types.Child.run" not in calls
    assert calls.count("src.types.B.run") == 1


def test_section6_external_parent_stops_search(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES,
        "src/ext.ts": (
            "import { Ext } from 'external-pkg';\n"
            "export class S extends Ext {\n"
            "  go() { this.dep.run(); }\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/ext.ts")
    assert "src.types.A.run" not in calls
    assert "src.types.B.run" not in calls
    assert "this.dep.run" in calls


def test_pr4_case_insensitive_import_does_not_match_locally_bound(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES,
        "src/pr4.ts": (
            "import { A, B } from './types';\nexport function f(a: B): void {\n  a.run();\n}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/pr4.ts")
    assert "src.types.A.run" not in calls
    assert calls == ["src.types.B.run"]


def test_review_fixes_reassignment_and_out_of_scope_shapes(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES,
        "src/review.ts": (
            "import { A, B, Child } from './types';\n"
            "export function c14ArrayDestr() {\n"
            "  let v = new A();\n"
            "  [v] = [new B()];\n"
            "  v.run();\n"
            "}\n"
            "export function c23ObjDestr(obj: { v: B }) {\n"
            "  let v = new A();\n"
            "  ({ v } = obj);\n"
            "  v.run();\n"
            "}\n"
            "export function c15AugAssign(flag: boolean) {\n"
            "  let v = new A();\n"
            "  v ||= new B();\n"
            "  v.run();\n"
            "}\n"
            "export function pr2ShapesLeftOut(xs: A[], holder: { a: A }) {\n"
            "  const { a } = holder;\n"
            "  a.run();\n"
            "  for (const x of xs) { x.run(); }\n"
            "  const cast = (xs as unknown as A);\n"
            "  cast.run();\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/review.ts")
    assert "src.types.A.run" not in calls
    assert "src.types.B.run" not in calls
    assert "src.types.Child.run" not in calls


def test_annotated_let_keeps_its_declared_type_after_assignment(tmp_path: Path) -> None:
    """The TypeScript compiler narrows on assignment only when the declared type is a union."""
    shapes = {
        "plain": ("let v: A = new A();", "v = new Child();", "src.types.A.run"),
        "parameter": ("", "v = new Child();", "src.types.A.run"),
        "no_initial_value": ("let v: A;", "v = new Child();", "src.types.A.run"),
        "nullable": ("let v: A | null = null;", "v = new Child();", "src.types.A.run"),
        "two_classes": ("let v: A | B = new A();", "v = new B();", None),
    }
    files = {"src/types.ts": _COMMON_CLASSES}
    for name, (declare, assign, _expected) in shapes.items():
        files[f"src/{name}.ts"] = (
            "import { A, B, Child } from './types';\n"
            f"export function go({'v: A' if name == 'parameter' else ''}) {{\n"
            f"  {declare}\n  {assign}\n  v.run();\n}}\n"
        )
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    for name, (_declare, _assign, expected) in shapes.items():
        runs = [
            c
            for c in _calls_for(res, f"src/{name}.ts")
            if c.startswith("src.types.") and c.endswith(".run")
        ]
        assert runs == ([expected] if expected else []), name


def test_ts_value_types_ignores_super_expression(tmp_path: Path) -> None:
    from arch_indexer.plugins.ts_value_types import TsValueTypes

    src = b"class A { run() {} }\nclass Sub extends A { go() { super.run(); } }\n"
    plugin = TypeScriptPlugin()
    tree = plugin._get_parser_for_path("src/a.ts").parse(src)
    vt = TsValueTypes(
        lambda _r: (src, tree.root_node),
        lambda _s, _c: (False, "", ""),
        lambda r, s: (r, s),
        lambda _r: "src.a",
        {"src.a.A.run"},
        lambda _n, _b: ([], ""),
        lambda _n, _b: frozenset(),
    )
    stack = [tree.root_node]
    member_nodes = []
    while stack:
        n = stack.pop()
        stack.extend(n.named_children)
        if n.type == "member_expression":
            member_nodes.append(n)
    assert len(member_nodes) == 1
    assert vt.target("src/a.ts", member_nodes[0]) is None


def test_login_safety_routes_stay_public(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        '{"name": "login-safety", "dependencies": {"express": "4.18.0"}}\n',
        encoding="utf-8",
    )
    (repo / "src" / "auth.ts").write_text(
        "export class AuthService {\n"
        "  verify(req: any): void {}\n"
        "  tryUser(req: any): any { return null; }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "app.ts").write_text(
        "import express from 'express';\n"
        "import { AuthService } from './auth';\n"
        "export class Controller {\n"
        "  constructor(private readonly auth: AuthService) {}\n"
        "  register(app: any, opts: { strict: boolean }): void {\n"
        "    app.get('/public-cond', (req: any, res: any) => {\n"
        "      if (opts.strict) { this.auth.verify(req); }\n"
        "      res.send('ok');\n"
        "    });\n"
        "    app.get('/public-try', (req: any, res: any) => {\n"
        "      const u = this.auth.tryUser(req);\n"
        "      res.send(u ? 'hi' : 'anon');\n"
        "    });\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(db_path, read_only=True) as store:
        eps = store.get_entrypoint_records()
        refs = [
            r["symbol_fqname"] for r in store.query_dicts('SELECT symbol_fqname FROM "references"')
        ]
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/public-cond"]["auth_status"] != "protected"
    assert by_route["/public-try"]["auth_status"] != "protected"
    assert "src.auth.AuthService.verify" in refs
    assert "src.auth.AuthService.tryUser" in refs


def test_incremental_plain_widens_on_signature_change_and_skips_on_body_edit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "incr-ts"}\n', encoding="utf-8")
    (repo / "src" / "types.ts").write_text(_COMMON_CLASSES, encoding="utf-8")
    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\nexport function plain(): A {\n  return new A();\n}\n",
        encoding="utf-8",
    )
    (repo / "src" / "consumer.ts").write_text(
        "import { plain } from './provider';\nexport function go(): void {\n  plain().run();\n}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)

    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(db_path, read_only=True) as store:
        calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]
    assert "src.types.A.run" in calls

    # 1. Body-only edit in provider.ts should NOT widen to consumer.ts
    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\n"
        "export function plain(): A {\n"
        "  const inst = new A();\n"
        "  return inst;\n"
        "}\n",
        encoding="utf-8",
    )
    extracted_paths: list[str] = []
    orig_extract = TypeScriptPlugin.extract_definitions

    def spy_extract(self, unit: IndexUnit):
        extracted_paths.extend(p.name for p in unit.files)
        return orig_extract(self, unit)

    with patch.object(TypeScriptPlugin, "extract_definitions", spy_extract):
        run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    assert "provider.ts" in extracted_paths
    assert "consumer.ts" not in extracted_paths

    # 2. Signature change in provider.ts (A -> B) MUST widen to consumer.ts
    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\nexport function plain(): B {\n  return new B();\n}\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    with IndexStore(db_path, read_only=True) as store:
        incr_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]

    full_cache = tmp_path / "full_cache"
    run_index(repo, offline=True, tier2_only=True, force_full=True, cache_dir=full_cache)
    full_db = RepoCachePaths.from_repo(repo, cache_dir_override=full_cache).index_db
    with IndexStore(full_db, read_only=True) as store:
        full_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]

    assert "src.types.B.run" in incr_calls
    assert "src.types.A.run" not in incr_calls
    assert incr_calls == full_calls


def test_old_db_without_api_hash_opens_and_migrates(tmp_path: Path) -> None:
    db_path = tmp_path / "old.db"
    with IndexStore(db_path) as store:
        store.conn.execute("CREATE TABLE files_old AS SELECT * FROM files")
    with sqlite3.connect(db_path) as conn:
        cols = [r[1] for r in conn.execute('PRAGMA table_info("files")').fetchall()]
        if "api_hash" in cols:
            conn.execute("ALTER TABLE files DROP COLUMN api_hash")

    with IndexStore(db_path, read_only=True) as ro_store:
        assert ro_store.get_file_records() == []

    with IndexStore(db_path) as rw_store:
        cols_after = {r[1] for r in rw_store.conn.execute('PRAGMA table_info("files")').fetchall()}
        assert "api_hash" in cols_after


def test_reassignment_scope_for_export_var_and_switch(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES,
        "src/reassigned.ts": (
            "import { A, Child } from './types';\n"
            "function getA(): A { return new A(); }\n"
            "export let expLet = getA();\n"
            "expLet = new Child();\n"
            "export function useExpLet() { expLet.run(); }\n"
            "export let cleanExpLet = getA();\n"
            "export function useCleanExpLet() { cleanExpLet.run(); }\n"
            "export var expVar = getA();\n"
            "expVar = new Child();\n"
            "export function useExpVar() { expVar.run(); }\n"
            "export function nestedVar(flag: boolean) {\n"
            "  if (flag) { var v = getA(); v.run(); }\n"
            "  v = new Child();\n"
            "}\n"
            "export function switchLet(k: number) {\n"
            "  switch (k) {\n"
            "    case 1:\n"
            "      let s = new A();\n"
            "      s.run();\n"
            "      break;\n"
            "    case 2:\n"
            "      s = new Child();\n"
            "      break;\n"
            "  }\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/reassigned.ts")
    assert calls.count("src.types.A.run") == 1
    assert "src.types.Child.run" not in calls
    assert "expLet.run" in calls
    assert "expVar.run" in calls
    assert "v.run" in calls
    assert "s.run" in calls


def test_inherited_this_return_preserves_receiver(tmp_path: Path) -> None:
    files = {
        "src/chain.ts": (
            "export class Base {\n"
            "  readonly self = this;\n"
            "  readonly fluent = this.inferredChain();\n"
            "  chain(): this { return this; }\n"
            "  inferredChain() { return this; }\n"
            "  aliasedChain() { const self = this; return self; }\n"
            "  run(): void {}\n"
            "}\n"
            "export class Sub extends Base {\n"
            "  run(): void {}\n"
            "}\n"
            "export function useSub(s: Sub): void {\n"
            "  s.chain().run();\n"
            "  new Sub().inferredChain().run();\n"
            "  s.aliasedChain().run();\n"
            "  new Sub().self.run();\n"
            "  s.fluent.run();\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/chain.ts")
    assert "src.chain.Base.chain" in calls
    assert "src.chain.Base.inferredChain" in calls
    assert "src.chain.Base.aliasedChain" in calls
    assert calls.count("src.chain.Sub.run") == 5
    assert "src.chain.Base.run" not in calls


def test_inherited_static_field_keeps_the_declaring_class(tmp_path: Path) -> None:
    files = {
        "src/stat.ts": (
            "export class Base {\n"
            "  static readonly inst = this;\n"
            "  static readonly made = this.fluent();\n"
            "  static fluent() { return this; }\n"
            "  static make(): void {}\n"
            "}\n"
            "export class Sub extends Base {\n"
            "  static make(): void {}\n"
            "}\n"
            "export function useField(): void {\n"
            "  Sub.inst.make();\n"
            "  Sub.made.make();\n"
            "}\n"
            "export function useCall(): void {\n"
            "  Sub.fluent().make();\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/stat.ts")
    assert calls.count("src.stat.Base.make") == 2
    assert calls.count("src.stat.Sub.make") == 1


def test_multiple_bases_order_and_agreement(tmp_path: Path) -> None:
    files = {
        "src/untyped.ts": (
            "export class RepoA { run(): void {} }\n"
            "export class RepoB { run(): void {} }\n"
            "export interface HasA { dep: RepoA; }\n"
            "export class HasUntypedB { dep = new RepoB(); }\n"
            "export interface Both extends HasA, HasUntypedB {}\n"
            "export function useBoth(x: Both): void { x.dep.run(); }\n"
        ),
        "src/ifaces.ts": (
            "import { Ext } from 'external-pkg';\n"
            "export interface Root { run(): void; }\n"
            "export interface Left extends Root {}\n"
            "export interface Right extends Root {}\n"
            "export interface Diamond extends Left, Right {}\n"
            "export interface A { run(): void; }\n"
            "export interface B { run(): void; }\n"
            "export interface WithExtAfter extends A, Ext {}\n"
            "export interface WithExtBefore extends Ext, A {}\n"
            "export interface Wrapper extends Ext {}\n"
            "export interface TransitiveExt extends A, Wrapper {}\n"
            "export interface Conflict extends A, B {}\n"
            "export interface TransitiveConflict extends Conflict, A {}\n"
            "export function useIfaces(\n"
            "  d: Diamond,\n"
            "  ea: WithExtAfter,\n"
            "  eb: WithExtBefore,\n"
            "  te: TransitiveExt,\n"
            "  c: Conflict,\n"
            "  tc: TransitiveConflict,\n"
            "): void {\n"
            "  d.run();\n"
            "  ea.run();\n"
            "  eb.run();\n"
            "  te.run();\n"
            "  c.run();\n"
            "  tc.run();\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    assert _calls_for(res, "src/untyped.ts") == ["src.untyped.RepoB", "x.dep.run"]
    assert _calls_for(res, "src/ifaces.ts") == [
        "src.ifaces.Root.run",
        "ea.run",
        "eb.run",
        "te.run",
        "c.run",
        "tc.run",
    ]


def test_api_hash_invalidates_on_export_let_reassignment(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "types.ts").write_text(_COMMON_CLASSES, encoding="utf-8")
    (repo / "src" / "provider.ts").write_text(
        "import { A, Child } from './types';\n"
        "function makeA(): A { return new A(); }\n"
        "export let shared = makeA();\n"
        "export function touch(): void { void Child; }\n",
        encoding="utf-8",
    )
    (repo / "src" / "consumer.ts").write_text(
        "import { shared } from './provider';\n"
        "export function runIt(): void {\n"
        "  shared.run();\n"
        "}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(db_path, read_only=True) as store:
        initial_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]
    assert "src.types.A.run" in initial_calls

    (repo / "src" / "provider.ts").write_text(
        "import { A, Child } from './types';\n"
        "function makeA(): A { return new A(); }\n"
        "export let shared = makeA();\n"
        "export function touch(): void { shared = new Child(); }\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    with IndexStore(db_path, read_only=True) as store:
        updated_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]
    assert "src.types.A.run" not in updated_calls
    assert "src.provider.shared.run" in updated_calls


def test_pr2_context_types_positive(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES + "export class Other { other(): void {} }\n",
        "src/ctx.ts": (
            "import { A, B } from './types';\n"
            "function withTx(cb: (tx: A) => void): void {}\n"
            "class Runner {\n"
            "  withB(cb: (tx: B) => void): void {}\n"
            "}\n"
            "function makeA() { return new A(); }\n"
            "const makeArrow = () => new A();\n"
            "function makeCall() { return makeA(); }\n"
            "function makeNullable(flag: boolean) {\n"
            "  if (flag) return null;\n"
            "  return new A();\n"
            "}\n"
            "async function makeAsync() { return new A(); }\n"
            "class ReadonlyHolder {\n"
            "  readonly dep = new A();\n"
            "  go(): void { this.dep.run(); }\n"
            "}\n"
            "interface SinglePick extends Pick<A, 'run' | 'other'> {}\n"
            "export async function runAll(\n"
            "  runner: Runner,\n"
            "  ro: Readonly<A>,\n"
            "  pa: Partial<A>,\n"
            "  rq: Required<A>,\n"
            "  nn: NonNullable<A | null>,\n"
            "  pk: Pick<A, 'run'>,\n"
            "  sp: SinglePick,\n"
            "  flag: boolean,\n"
            "): Promise<void> {\n"
            "  withTx((tx) => tx.run());\n"
            "  withTx(tx => tx.run());\n"
            "  runner.withB((tx) => tx.run());\n"
            "  makeA().run();\n"
            "  makeArrow().run();\n"
            "  makeCall().run();\n"
            "  makeNullable(flag).run();\n"
            "  (await makeAsync()).run();\n"
            "  ro.run();\n"
            "  pa.run();\n"
            "  rq.run();\n"
            "  nn.run();\n"
            "  pk.run();\n"
            "  sp.run();\n"
            "  const condNull = flag ? new A() : null;\n"
            "  condNull.run();\n"
            "  const condUndef = flag ? undefined : makeA();\n"
            "  condUndef.run();\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/ctx.ts")
    assert calls.count("src.types.A.run") == 16
    assert calls.count("src.types.B.run") == 1


def test_pr2_lookalikes_and_review_cases_stay_unresolved(tmp_path: Path) -> None:
    files = {
        "src/types.ts": _COMMON_CLASSES,
        "src/file1.ts": (
            "import { A } from './types';\nexport function withTx(cb: (tx: A) => void): void {}\n"
        ),
        "src/file2.ts": (
            "import { B } from './types';\nexport function withTx(cb: (tx: B) => void): void {}\n"
        ),
        "src/review_pr2.ts": (
            "import { A, B } from './types';\n"
            "import { withTx } from './file2';\n"
            "import { extWithTx } from 'external-pkg';\n"
            "interface OmitSub extends Omit<A, 'run'>, B {}\n"
            "interface PickSubOther extends Pick<A, 'other'>, B {}\n"
            "interface PickSubMulti extends Pick<A, 'run'>, B {}\n"
            "class MutField {\n"
            "  dep = new A();\n"
            "  swap(): void { this.dep = new B() as any; }\n"
            "  go(): void { this.dep.run(); }\n"
            "}\n"
            "function diffReturns(flag: boolean) {\n"
            "  if (flag) return new A();\n"
            "  return new B();\n"
            "}\n"
            "function bareReturn(flag: boolean) {\n"
            "  if (flag) return;\n"
            "  return new A();\n"
            "}\n"
            "function recursiveFn(n: number) {\n"
            "  if (n > 0) return recursiveFn(n - 1);\n"
            "  return new A();\n"
            "}\n"
            "function retReassigned(flag: boolean) {\n"
            "  let v = new A();\n"
            "  if (flag) v = new B();\n"
            "  return v;\n"
            "}\n"
            "async function asyncNoAwait() { return new A(); }\n"
            "export function check(\n"
            "  c12: OmitSub,\n"
            "  c13a: PickSubOther,\n"
            "  c13b: PickSubMulti,\n"
            "  pkOther: Pick<A, 'other'>,\n"
            "  omitVal: Omit<A, 'other'>,\n"
            "  aOrNull: A | null,\n"
            "  aVal: A,\n"
            "): void {\n"
            "  c12.run();\n"
            "  c13a.run();\n"
            "  c13b.run();\n"
            "  pkOther.run();\n"
            "  omitVal.run();\n"
            "  (aOrNull ?? aVal).run();\n"
            "  (aOrNull || aVal).run();\n"
            "  diffReturns(true).run();\n"
            "  bareReturn(true).run();\n"
            "  recursiveFn(1).run();\n"
            "  retReassigned(true).run();\n"
            "  asyncNoAwait().run();\n"
            "  extWithTx((tx) => tx.run());\n"
            "  withTx((tx) => tx.run());\n"
            "}\n"
        ),
    }
    res = _index_ts_unit(tmp_path, files)
    assert res.success is True
    calls = _calls_for(res, "src/review_pr2.ts")
    assert "src.types.A.run" not in calls
    # Only withTx((tx) => tx.run()) imported from ./file2 resolves to B.run.
    assert calls.count("src.types.B.run") == 1


def test_api_hash_invalidates_on_inferred_return_statement_change(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "types.ts").write_text(_COMMON_CLASSES, encoding="utf-8")
    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\n"
        "export function make() {\n"
        "  return new A();\n"
        "}\n"
        "export const makeArrow = () => new A();\n",
        encoding="utf-8",
    )
    (repo / "src" / "consumer.ts").write_text(
        "import { make, makeArrow } from './provider';\n"
        "export function runIt(): void {\n"
        "  make().run();\n"
        "  makeArrow().run();\n"
        "}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(db_path, read_only=True) as store:
        initial_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]
    assert initial_calls.count("src.types.A.run") == 2

    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\n"
        "export function make() {\n"
        "  return new B();\n"
        "}\n"
        "export const makeArrow = () => new B();\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    with IndexStore(db_path, read_only=True) as store:
        incr_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]

    full_cache = tmp_path / "full_cache"
    run_index(repo, offline=True, tier2_only=True, force_full=True, cache_dir=full_cache)
    full_db = RepoCachePaths.from_repo(repo, cache_dir_override=full_cache).index_db
    with IndexStore(full_db, read_only=True) as store:
        full_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]

    assert incr_calls.count("src.types.B.run") == 2
    assert "src.types.A.run" not in incr_calls
    assert incr_calls == full_calls


def test_api_hash_invalidates_on_inferred_body_local_change(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "types.ts").write_text(_COMMON_CLASSES, encoding="utf-8")
    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\n"
        "export function make() {\n"
        "  const x = new A();\n"
        "  return x;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "consumer.ts").write_text(
        "import { make } from './provider';\nexport function runIt(): void {\n  make().run();\n}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db

    (repo / "src" / "provider.ts").write_text(
        "import { A, B } from './types';\n"
        "export function make() {\n"
        "  const x = new B();\n"
        "  return x;\n"
        "}\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache_dir)
    with IndexStore(db_path, read_only=True) as store:
        incr_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]

    full_cache = tmp_path / "full_cache"
    run_index(repo, offline=True, tier2_only=True, force_full=True, cache_dir=full_cache)
    full_db = RepoCachePaths.from_repo(repo, cache_dir_override=full_cache).index_db
    with IndexStore(full_db, read_only=True) as store:
        full_calls = [
            r["symbol_fqname"]
            for r in store.query_dicts(
                'SELECT symbol_fqname FROM "references" WHERE file_path = ?',
                ("src/consumer.ts",),
            )
        ]

    assert "src.types.B.run" in incr_calls
    assert "src.types.A.run" not in incr_calls
    assert incr_calls == full_calls


def test_api_hash_stable_for_unannotated_void_body_edit() -> None:
    import tree_sitter_typescript as tsts
    from tree_sitter import Language, Parser

    from arch_indexer.plugins.ts_value_types import ts_api_signature_hash

    parser = Parser(Language(tsts.language_typescript()))
    src1 = b"export function main() {\n  const x = 1;\n  return;\n}\n"
    src2 = b"export function main() {\n  const x = 2;\n  return;\n}\n"
    h1 = ts_api_signature_hash(parser.parse(src1).root_node)
    h2 = ts_api_signature_hash(parser.parse(src2).root_node)
    assert h1 == h2
