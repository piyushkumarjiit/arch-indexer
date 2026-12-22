// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { clearChunkCache, seedCachedChunk } from "../src/data/chunks";
import { useViewerStore } from "../src/state/store";
import type { OverviewData, PartChunk, SearchTuple } from "../src/types/bundle";

class ResizeObserverMock { observe() {} unobserve() {} disconnect() {} }
vi.stubGlobal("ResizeObserver", ResizeObserverMock);
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const overview: OverviewData = {
  schema_version: "2.0",
  repo_name: "demo-app",
  generated_at_commit: "abc1234",
  include_tests: false,
  tier_summary: { scip_files: 3, treesitter_files: 0, total_files: 3, excluded_test_files: 0, tier2_modules: [] },
  parts: [{ id: "part:api", name: "api", kind: "service", root: "api", group_ids: [], counts: { files: 3, loc: 100, entrypoints: 6, symbols: 6 }, evidence: [] }],
  groups: [],
  boundaries: [],
  edges: [],
  flow_index: [
    { id: "f1", entry_id: "ep:GET:/users", part_id: "part:api", step_count: 2, ends_at: "ds:postgres", end_reason: "boundary" },
    { id: "f2", entry_id: "ep:POST:/orders", part_id: "part:api", step_count: 4, ends_at: "ds:postgres", end_reason: "boundary" },
    { id: "f3", entry_id: "ep:POST:/pay", part_id: "part:api", step_count: 3, ends_at: "ext:stripe", end_reason: "boundary" },
    { id: "f4", entry_id: "ep:DELETE:/sessions", part_id: "part:api", step_count: 1, ends_at: "ds:redis", end_reason: "boundary" },
    { id: "f5", entry_id: "ep:GET:/health", part_id: "part:api", step_count: 1, ends_at: "ep:GET:/health", end_reason: "no-outgoing-edges" },
  ],
  delta: { changed_files: [], new_files: [] },
  chunks: {},
};

const chunks: Record<string, PartChunk> = {
  "part:api": {
    schema_version: "2.0",
    part_id: "part:api",
    files: [],
    nodes: [
      { id: "ep:GET:/users", kind: "entrypoint", label: "GET /users", module_id: "m", file: "a.py", line: 1, tier: "tier1", confidence: "exact", evidence: [], metadata: { method: "GET", route: "/users", auth: "jwt" } },
      { id: "ep:POST:/orders", kind: "entrypoint", label: "POST /orders", module_id: "m", file: "b.py", line: 2, tier: "tier1", confidence: "exact", evidence: [], metadata: { method: "POST", route: "/orders", auth: ["login_required"] } },
      { id: "ep:POST:/pay", kind: "entrypoint", label: "POST /pay", module_id: "m", file: "c.py", line: 3, tier: "tier1", confidence: "exact", evidence: [], metadata: { method: "POST", route: "/pay", auth: "jwt" } },
      { id: "ep:DELETE:/sessions", kind: "entrypoint", label: "DELETE /sessions", module_id: "m", file: "d.py", line: 4, tier: "tier1", confidence: "exact", evidence: [], metadata: { method: "DELETE", route: "/sessions", auth: true } },
      { id: "ep:GET:/health", kind: "entrypoint", label: "GET /health", module_id: "m", file: "e.py", line: 5, tier: "tier1", confidence: "exact", evidence: [], metadata: { method: "GET", route: "/health", auth: false } },
    ],
    edges: [],
    flows: [{ id: "f2", entry_id: "ep:POST:/orders", steps: [{ node_id: "ep:POST:/orders", edge_kind: null, file: "b.py", line: 2 }, { node_id: "ds:postgres", edge_kind: "writes", file: "b.py", line: 8 }], ends_at: "ds:postgres", end_reason: "boundary" }],
  },
};

const searchIndex: SearchTuple[] = [["ep:GET:/metrics", "GET /metrics", "entrypoint", "part:api", "/metrics"]];
const setVal = (el: HTMLSelectElement | HTMLInputElement, v: string) => {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value")!.set!.call(el, v);
  el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
};

describe("FlowsDrawer (U-3)", () => {
  let container: HTMLDivElement | null = null;
  let root: Root | null = null;

  beforeEach(() => {
    window.__ARCH_OVERVIEW__ = undefined;
    useViewerStore.getState().initFromOverview(overview);
    useViewerStore.setState({ chunks, searchIndex });
  });

  afterEach(() => {
    clearChunkCache();
    if (root) { act(() => { root!.unmount(); }); root = null; }
    container?.remove();
    container = null;
  });

  it("opens from Overview Explore all button, filters all routes & flows, and launches FlowBanner in 1 click", async () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<App />); });

    await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="overview-explore-flows"]')!.click(); });
    const items = () => Array.from(container!.querySelectorAll<HTMLButtonElement>('[data-testid="flows-drawer-item"]'));
    expect(items()).toHaveLength(6);

    const methodSel = container.querySelector<HTMLSelectElement>('[data-testid="flows-filter-method"]')!;
    const dsSel = container.querySelector<HTMLSelectElement>('[data-testid="flows-filter-datastore"]')!;
    const authSel = container.querySelector<HTMLSelectElement>('[data-testid="flows-filter-auth"]')!;
    const hopsSel = container.querySelector<HTMLSelectElement>('[data-testid="flows-filter-hops"]')!;
    const searchEl = container.querySelector<HTMLInputElement>('[data-testid="flows-search-input"]')!;

    expect(Array.from(dsSel.options).map((o) => o.value)).not.toContain("ep:GET:/health");

    await act(async () => { setVal(methodSel, "GET"); });
    expect(items()).toHaveLength(3);
    expect(items().some((el) => el.textContent?.includes("/metrics"))).toBe(true);
    await act(async () => { setVal(methodSel, "POST"); });
    expect(items()).toHaveLength(2);
    await act(async () => { setVal(dsSel, "ds:postgres"); });
    expect(items()).toHaveLength(1);
    await act(async () => { setVal(methodSel, "ALL"); setVal(dsSel, "ALL"); setVal(authSel, "auth"); });
    expect(items()).toHaveLength(4);
    expect(items().some((el) => el.textContent?.includes("login_required"))).toBe(true);
    await act(async () => { setVal(authSel, "public"); });
    expect(items()).toHaveLength(1);
    expect(items()[0].textContent).toContain("/health");
    expect(items()[0].textContent).not.toContain("ep:GET:/health");
    await act(async () => { setVal(authSel, "all"); setVal(hopsSel, "3"); setVal(searchEl, "orders"); });
    expect(items()).toHaveLength(1);

    await act(async () => { items()[0].click(); });
    expect(container.querySelector('[data-testid="flow-banner"]')?.textContent).toContain("step 1 of 2");
  });

  it("loads part chunks when opened from Overview before chunks are loaded so auth filters work", async () => {
    const overviewWithChunks: OverviewData = {
      ...overview,
      chunks: { "part:api": { file: "part_api.js", bytes: 1, sha256: "" } },
    };
    useViewerStore.getState().initFromOverview(overviewWithChunks);
    useViewerStore.setState({ searchIndex });
    seedCachedChunk(chunks["part:api"]);
    expect(useViewerStore.getState().chunks).toEqual({});

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<App />); });

    await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="overview-explore-flows"]')!.click(); });
    const items = () => Array.from(container!.querySelectorAll<HTMLButtonElement>('[data-testid="flows-drawer-item"]'));
    const authSel = container.querySelector<HTMLSelectElement>('[data-testid="flows-filter-auth"]')!;

    await act(async () => { setVal(authSel, "auth"); });
    expect(items()).toHaveLength(4);
    expect(items().some((el) => el.textContent?.includes("login_required"))).toBe(true);

    await act(async () => { setVal(authSel, "public"); });
    expect(items()).toHaveLength(1);
    expect(items()[0].textContent).toContain("/health");
  });

  it("leaves loading state and shows an error when chunk loading fails", async () => {
    const overviewWithChunks: OverviewData = {
      ...overview,
      chunks: { "part:api": { file: "part_api.js", bytes: 100, sha256: "" } },
    };
    useViewerStore.getState().initFromOverview(overviewWithChunks);
    useViewerStore.setState({ searchIndex });

    const originalCreateElement = document.createElement.bind(document);
    const createElSpy = vi.spyOn(document, "createElement").mockImplementation((tagName: string) => {
      const el = originalCreateElement(tagName);
      if (tagName.toLowerCase() === "script") {
        queueMicrotask(() => {
          el.onerror?.(new Event("error"));
        });
      }
      return el;
    });

    try {
      container = document.createElement("div");
      document.body.appendChild(container);
      root = createRoot(container);
      await act(async () => { root!.render(<App />); });

      await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="overview-explore-flows"]')!.click(); });

      const authSel = container.querySelector<HTMLSelectElement>('[data-testid="flows-filter-auth"]')!;
      await act(async () => { setVal(authSel, "auth"); });

      const drawer = container.querySelector('[data-testid="flows-drawer"]')!;
      expect(drawer.textContent).not.toContain("Loading part details...");
      const errEl = container.querySelector('[data-testid="flows-drawer-error"]');
      expect(errEl).not.toBeNull();
      expect(errEl!.textContent).toContain("Failed to load");
    } finally {
      createElSpy.mockRestore();
    }
  });
});
