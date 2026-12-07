from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts(tmp_path: Path, files: dict[str, str]):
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


def test_fqd_local_const_shadowing_and_sibling_import(tmp_path: Path) -> None:
    files = {
        "src/web/api.ts": (
            "import { formatPrompt } from '../providers/provider';\n"
            "export async function call(prompt: string) {\n"
            "  return formatPrompt(prompt);\n"
            "}\n"
        ),
        "src/providers/provider.ts": (
            "export function formatPrompt(s: string) { return s.trim(); }\n"
            "export async function runWithLocalCall() {\n"
            "  const call = (t: string) => t;\n"
            "  return call('hello');\n"
            "}\n"
        ),
        "src/providers/consumer.ts": (
            "import { call } from '../web/api';\n"
            "export function shadowed() {\n"
            "  const call = (t: string) => t;\n"
            "  return call('local');\n"
            "}\n"
            "export function unshadowed() {\n"
            "  return call('remote');\n"
            "}\n"
        ),
    }
    res = _index_ts(tmp_path, files)
    assert res.success is True

    provider_calls = _calls_for(res, "src/providers/provider.ts")
    assert "src.web.api.call" not in provider_calls
    assert "call" in provider_calls

    consumer_calls = _calls_for(res, "src/providers/consumer.ts")
    assert consumer_calls.count("src.web.api.call") == 1
    assert "call" in consumer_calls


def test_ts_lexical_shadowing_forms_and_jsx(tmp_path: Path) -> None:
    files = {
        "src/shared.ts": (
            "export function send() {}\n"
            "export function err() {}\n"
            "export function item() {}\n"
            "export function idx() {}\n"
            "export function hoisted() {}\n"
            "export function CompareModal() { return null; }\n"
        ),
        "src/cases.tsx": (
            "import { send, CompareModal } from './shared';\n"
            "export function helper() {}\n"
            "export function runParam(send: () => void) {\n"
            "  send();\n"
            "}\n"
            "export const runArrow = (send: () => void) => send();\n"
            "export function runDestructure(opts: any, arr: any[]) {\n"
            "  const { send: localSend = () => {} } = opts;\n"
            "  const [item] = arr;\n"
            "  localSend();\n"
            "  item();\n"
            "}\n"
            "export function runDestructureShorthand(opts: any) {\n"
            "  const { send } = opts;\n"
            "  send();\n"
            "}\n"
            "export function runCatchAndLoops(xs: any[]) {\n"
            "  try {\n"
            "    for (const item of xs) { item(); }\n"
            "    for (let idx = 0; idx < 1; idx++) { idx(); }\n"
            "  } catch (err: any) {\n"
            "    err();\n"
            "  }\n"
            "}\n"
            "export function runHoistedVarAndFn() {\n"
            "  if (true) {\n"
            "    var hoisted = () => {};\n"
            "  }\n"
            "  hoisted();\n"
            "  helper();\n"
            "  function helper() {}\n"
            "}\n"
            "export function runJsxShadow() {\n"
            "  const CompareModal = () => null;\n"
            "  return <CompareModal />;\n"
            "}\n"
            "export function runUnshadowed() {\n"
            "  send();\n"
            "  helper();\n"
            "}\n"
        ),
    }
    res = _index_ts(tmp_path, files)
    assert res.success is True

    calls = _calls_for(res, "src/cases.tsx")
    assert calls.count("src.shared.send") == 1
    assert calls.count("src.cases.helper") == 1
    assert "src.shared.err" not in calls
    assert "src.shared.item" not in calls
    assert "src.shared.idx" not in calls
    assert "src.shared.hoisted" not in calls
    assert "src.shared.CompareModal" not in calls


def test_ts_switch_case_lexical_scope_and_hoisted_for_in_var(tmp_path: Path) -> None:
    files = {
        "src/api.ts": (
            "export function call() {}\n"
            "export function fallback() {}\n"
            "export function item() {}\n"
            "export function key() {}\n"
            "export function inner() {}\n"
        ),
        "src/dispatch.ts": (
            "import { call, fallback, item, key, inner } from './api';\n"
            "export function dispatchSwitch(m: string) {\n"
            "  switch (m) {\n"
            "    case 'a':\n"
            "      const call = () => {};\n"
            "      return call();\n"
            "    default:\n"
            "      function fallback() {}\n"
            "      return fallback();\n"
            "  }\n"
            "}\n"
            "export function dispatchBracedSwitch(m: string) {\n"
            "  switch (m) {\n"
            "    case 'a': {\n"
            "      const call = () => {};\n"
            "      return call();\n"
            "    }\n"
            "    case 'b':\n"
            "      return call();\n"
            "  }\n"
            "}\n"
            "export function dispatchForInVar(xs: any[], obj: Record<string, any>) {\n"
            "  for (var item of xs) {\n"
            "    var inner = () => {};\n"
            "  }\n"
            "  for (var key in obj) {}\n"
            "  item();\n"
            "  key();\n"
            "  inner();\n"
            "}\n"
            "export function dispatchUnshadowed() {\n"
            "  fallback();\n"
            "  item();\n"
            "  key();\n"
            "  inner();\n"
            "}\n"
        ),
    }
    res = _index_ts(tmp_path, files)
    assert res.success is True

    calls = _calls_for(res, "src/dispatch.ts")
    assert calls.count("src.api.call") == 1
    assert calls.count("src.api.fallback") == 1
    assert calls.count("src.api.item") == 1
    assert calls.count("src.api.key") == 1
    assert calls.count("src.api.inner") == 1
    assert "call" in calls
    assert "fallback" in calls
    assert "item" in calls
    assert "key" in calls
    assert "inner" in calls


def test_ts_case_insensitive_instance_method_resolution_with_shadowing(tmp_path: Path) -> None:
    files = {
        "src/store.ts": ("export class Store {\n  alerts() {\n    return [];\n  }\n}\n"),
        "src/api.ts": "export function call() {}\n",
        "src/app.ts": (
            "import { Store } from './store';\n"
            "import * as api from './api';\n"
            "export function createApp(store: Store) {\n"
            "  return store.alerts();\n"
            "}\n"
            "export function runWithLocalStore() {\n"
            "  const store = new Store();\n"
            "  return store.alerts();\n"
            "}\n"
            "export function runWithShadowedNamespace(api: { call: () => void }) {\n"
            "  return api.call();\n"
            "}\n"
        ),
    }
    res = _index_ts(tmp_path, files)
    assert res.success is True

    calls = _calls_for(res, "src/app.ts")
    assert calls.count("src.store.Store.alerts") == 2
    assert "src.api.call" not in calls
    assert "api.call" in calls
