import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useViewerStore } from "../src/state/store";
import type { OverviewData, PartChunk, RuntimeOverlayData } from "../src/types/bundle";
import { Inspector } from "../src/ui/Inspector";
import { TraceReplay } from "../src/ui/TraceReplay";

function makeFixture(): { overview: OverviewData; chunk: PartChunk; runtime: RuntimeOverlayData } {
  const overview: OverviewData = {
    schema_version: "2",
    repo_name: "demo",
    generated_at_commit: "abc123",
    include_tests: false,
    delta: { changed_files: [], new_files: [] },
    chunks: {},
    tier_summary: { scip_files: 0, treesitter_files: 1, total_files: 1, excluded_test_files: 0, tier2_modules: [] },
    parts: [{ id: "part:api", name: "api", kind: "service", root: "api", group_ids: ["mod:api"], counts: { files: 1, loc: 50, entrypoints: 1, symbols: 2 }, evidence: [] }],
    groups: [{ id: "mod:api", name: "api", part_id: "part:api", path: "api", language: "python", tier: "treesitter", counts: { files: 1, symbols: 2 } }],
    boundaries: [],
    edges: [],
    flow_index: [],
  };
  const chunk: PartChunk = {
    schema_version: "2",
    part_id: "part:api",
    files: [{
      path: "api/handler.py", module_id: "mod:api", language: "python", tier: "treesitter", loc: 50, is_infra: false,
      symbols: [{ name: "create_item", kind: "function", line: 10 }, { name: "validate_payload", kind: "function", line: 28 }],
    }],
    nodes: [
      { id: "ep:POST:/items", kind: "entrypoint", label: "POST /items", module_id: "mod:api", file: "api/handler.py", line: 10, symbol: "api.handler.create_item", tier: "treesitter", confidence: "exact", evidence: [{ file: "api/handler.py", line: 10, source: "tree-sitter" }] },
      { id: "sym:api.handler.validate_payload", kind: "symbol", label: "validate_payload", module_id: "mod:api", file: "api/handler.py", line: 28, symbol: "api.handler.validate_payload", tier: "treesitter", confidence: "exact", evidence: [{ file: "api/handler.py", line: 28, source: "tree-sitter" }] },
    ],
    edges: [],
    flows: [],
  };
  const runtime: RuntimeOverlayData = {
    schema_version: "1",
    source: { kind: "otlp-json", uri_redacted: "local", service_names: ["api"] },
    captured_at: "2026-12-23T00:00:00Z",
    static_commit: "abc123",
    node_metrics: {
      "ep:POST:/items": {
        span_count: 3, error_count: 1, p50_ms: 4, p95_ms: 9, match_tier: "code",
        top_exceptions: [["ValueError", 1]],
        error_frames: [{ file: "api/handler.py", line: 28, fqname: "api.handler.validate_payload" }],
      },
    },
    edge_metrics: {},
    traces: [{
      trace_id: "tr-err-1", root_node_id: "ep:POST:/items",
      spans: [{ span_id: "sp-1", parent_id: null, node_id: "ep:POST:/items", name: "POST /items", start_ns: 1000, dur_ns: 5000000, status: "ERROR", match_tier: "code", exception_type: "ValueError" }],
    }],
    unmatched: { span_count: 0, top_names: [] },
  };
  return { overview, chunk, runtime };
}

describe("TraceReplay exception frame jump (D-2b)", () => {
  let root: Root | null = null;
  let container: HTMLDivElement | null = null;
  afterEach(() => {
    if (root) { act(() => root?.unmount()); root = null; }
    if (container) { container.remove(); container = null; }
  });
  function mount(element: React.ReactElement) {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    act(() => root!.render(element));
    return container;
  }

  it("renders clickable exception badge and stack frames in TraceReplay", () => {
    const { runtime } = makeFixture();
    const onJumpToFrame = vi.fn();
    const el = mount(<TraceReplay trace={runtime.traces[0]} spanIndex={0} runtime={runtime} onPrev={() => {}} onNext={() => {}} onExit={() => {}} onJumpToFrame={onJumpToFrame} />);
    const frameBtn = el.querySelector<HTMLButtonElement>('[data-testid="trace-replay-frame"]')!;
    expect(frameBtn.textContent).toContain("api/handler.py:28");
    act(() => frameBtn.click());
    expect(onJumpToFrame).toHaveBeenCalledWith({ file: "api/handler.py", line: 28, fqname: "api.handler.validate_payload" }, "ep:POST:/items");
    act(() => el.querySelector<HTMLButtonElement>('[data-testid="trace-replay-exception"]')!.click());
    expect(onJumpToFrame).toHaveBeenCalledTimes(2);
  });

  it("jumpToErrorFrame focuses exact symbol node and opens file:line in Inspector", async () => {
    const { overview, chunk, runtime } = makeFixture();
    const store = useViewerStore.getState();
    store.initFromOverview(overview);
    store.upsertChunk(chunk);
    store.setRuntimeOverlay(runtime);
    store.startTrace("tr-err-1");
    await act(async () => {
      await useViewerStore.getState().jumpToErrorFrame({ file: "api/handler.py", line: 28, fqname: "api.handler.validate_payload" }, "ep:POST:/items");
    });
    const state = useViewerStore.getState();
    expect(state.level).toBe("symbol");
    expect(state.selectedNodeId).toBe("sym:api.handler.validate_payload");
    expect(state.inspectorOpen).toBe(true);
    const el = mount(<Inspector open={state.inspectorOpen} overview={overview} chunks={state.chunks} selectedNode={null} selectedNodeId={state.selectedNodeId} selectedEdge={null} visibleEdges={[]} descriptions={null} runtime={runtime} dataflow={null} focusedFrame={state.focusedFrame} onClose={() => {}} onSelectNode={() => {}} onStartFlow={() => {}} onJumpToFrame={vi.fn()} />);
    const focused = el.querySelector('[data-testid="inspector-focused-frame"]')!;
    expect(focused.textContent).toContain("api/handler.py:28");
    expect(focused.textContent).toContain("api.handler.validate_payload");
  });

  it("resolves file-view symbol when not in chunk.nodes and falls back cleanly", async () => {
    const { overview, chunk, runtime } = makeFixture();
    chunk.nodes = chunk.nodes.filter((n) => n.id !== "sym:api.handler.validate_payload");
    const store = useViewerStore.getState();
    store.initFromOverview(overview);
    store.upsertChunk(chunk);
    store.setRuntimeOverlay(runtime);
    await act(async () => {
      await useViewerStore.getState().jumpToErrorFrame({ file: "api/handler.py", line: 28, fqname: "api.handler.validate_payload" }, "ep:POST:/items");
    });
    expect(useViewerStore.getState().selectedNodeId).toBe("sym:api/handler.py:validate_payload:28");
    await act(async () => {
      await useViewerStore.getState().jumpToErrorFrame({ file: "missing/other.py", line: 99 }, "ep:POST:/items");
    });
    expect(useViewerStore.getState().selectedNodeId).toBe("ep:POST:/items");
  });
});
