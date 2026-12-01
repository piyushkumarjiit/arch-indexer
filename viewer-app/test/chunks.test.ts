import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { readFileSync } from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clearChunkCache, getCachedChunk, loadPartChunk, loadSearchIndex } from "../src/data/chunks";
import { App, parseHashNodeId } from "../src/App";
import { useViewerStore } from "../src/state/store";
import type { OverviewData, PartChunk, RuntimeOverlayData, SearchTuple } from "../src/types/bundle";

class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}
vi.stubGlobal("ResizeObserver", ResizeObserverMock);
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const FQD_DIR = path.resolve(__dirname, "../fixtures/fqd");

function readFqdOverview(): OverviewData {
  return JSON.parse(readFileSync(path.join(FQD_DIR, "overview.json"), "utf-8")) as OverviewData;
}

function makeFixtureScriptLoader(baseDir: string) {
  return async (src: string) => {
    const fileName = src.split("/").pop()!;
    const fullPath = path.join(baseDir, "chunks", fileName);
    const code = readFileSync(fullPath, "utf-8");
    const fn = new Function("window", code);
    fn(window);
  };
}

describe("JSONP chunk and search loader", () => {
  afterEach(() => {
    clearChunkCache();
    delete window.__ARCH_CHUNK__;
    delete window.__ARCH_SEARCH__;
  });

  it("loads and resolves the requested part chunk from JSONP", async () => {
    const overview = readFqdOverview();
    const loader = makeFixtureScriptLoader(FQD_DIR);

    const serverChunk = await loadPartChunk("part:server", overview, {
      basePath: "arch/chunks",
      scriptLoader: loader,
    });
    expect(serverChunk.part_id).toBe("part:server");
    expect(serverChunk.schema_version).toBe("2.0");
    expect(serverChunk.nodes.some((n) => n.id === "ep:GET:/api/accounts")).toBe(true);
    expect(serverChunk.flows.some((f) => f.end_reason === "no-boundary-detected")).toBe(true);

    const webChunk = await loadPartChunk("part:web", overview, {
      basePath: "arch/chunks",
      scriptLoader: loader,
    });
    expect(webChunk.part_id).toBe("part:web");
    expect(webChunk.nodes.some((n) => n.id === "fe:web.fetchAccounts")).toBe(true);
  });

  it("caches loaded chunks so subsequent requests do not re-inject scripts", async () => {
    const overview = readFqdOverview();
    let calls = 0;
    const baseLoader = makeFixtureScriptLoader(FQD_DIR);
    const countingLoader = async (src: string) => {
      calls++;
      await baseLoader(src);
    };

    const first = await loadPartChunk("part:server", overview, { scriptLoader: countingLoader });
    const second = await loadPartChunk("part:server", overview, { scriptLoader: countingLoader });
    expect(calls).toBe(1);
    expect(second).toBe(first);
  });

  it("rejects when chunk byte size does not match overview.chunks metadata", async () => {
    const overview = readFqdOverview();
    overview.chunks["part:server"] = {
      ...overview.chunks["part:server"],
      bytes: 12,
    };
    const loader = makeFixtureScriptLoader(FQD_DIR);

    await expect(
      loadPartChunk("part:server", overview, { scriptLoader: loader }),
    ).rejects.toThrow(/byte-size check failed/i);
  });

  it("loads search index JSONP lazily and resolves SearchTuple rows", async () => {
    const loader = makeFixtureScriptLoader(FQD_DIR);
    const entries: SearchTuple[] = await loadSearchIndex({ scriptLoader: loader });
    expect(entries.length).toBeGreaterThanOrEqual(5);
    const accounts = entries.find((e) => e[0] === "ep:GET:/api/accounts");
    expect(accounts).toEqual([
      "ep:GET:/api/accounts",
      "GET /api/accounts",
      "entrypoint",
      "part:server",
      "/api/accounts",
    ]);
  });

  it("parses #node= deep links and navigates to the target node", async () => {
    const overview = readFqdOverview();
    // Seed chunks via vm to simulate script load in store navigation
    const chunks: Record<string, PartChunk> = {};
    for (const [, meta] of Object.entries(overview.chunks)) {
      const code = readFileSync(path.join(FQD_DIR, "chunks", meta.file), "utf-8");
      const sandbox: { window: Record<string, unknown> } = { window: {} };
      sandbox.window.__ARCH_CHUNK__ = (id: string, payload: PartChunk) => {
        chunks[id] = payload;
      };
      vm.runInNewContext(code, sandbox);
    }

    expect(parseHashNodeId("#node=ep%3AGET%3A%2Fapi%2Faccounts")).toBe("ep:GET:/api/accounts");
    expect(parseHashNodeId("")).toBeNull();

    useViewerStore.setState({ overview, chunks });
    await useViewerStore.getState().navigateToNodeId("ep:GET:/api/accounts");

    const state = useViewerStore.getState();
    expect(state.level).toBe("symbol");
    expect(state.partId).toBe("part:server");
    expect(state.symbolId).toBe("ep:GET:/api/accounts");
    expect(state.selectedNodeId).toBe("ep:GET:/api/accounts");
  });

  it("resets chunk/search cache on initFromOverview, syncs upsertChunk, resets file input, and handles TraceReplay keys", async () => {
    const overview = readFqdOverview();
    const loader = makeFixtureScriptLoader(FQD_DIR);
    await loadPartChunk("part:server", overview, { scriptLoader: loader });
    await loadSearchIndex({ scriptLoader: loader });
    expect(getCachedChunk("part:server")).toBeDefined();

    useViewerStore.setState({ searchIndex: [["id", "lbl", "kind", "part:server"]] });
    useViewerStore.getState().initFromOverview({ ...overview, repo_name: "second-repo" });
    expect(getCachedChunk("part:server")).toBeUndefined();
    expect(useViewerStore.getState().chunks).toEqual({});
    expect(useViewerStore.getState().searchIndex).toBeNull();

    const chunkPayload: PartChunk = {
      schema_version: "2.0",
      part_id: "part:server",
      files: [],
      nodes: [],
      edges: [],
      flows: [],
    };
    useViewerStore.getState().upsertChunk(chunkPayload);
    expect(getCachedChunk("part:server")).toEqual(chunkPayload);
    expect(useViewerStore.getState().chunks["part:server"]).toEqual(chunkPayload);

    const runtimeOverlay: RuntimeOverlayData = {
      schema_version: "1.0",
      source: { kind: "otlp-json", uri_redacted: "t.json", service_names: ["fqd-server"] },
      captured_at: "2026-11-26T12:00:00Z",
      static_commit: overview.generated_at_commit ?? "",
      node_metrics: {},
      edge_metrics: {},
      traces: [
        {
          trace_id: "trace-1",
          root_node_id: "ep:GET:/api/accounts",
          spans: [
            {
              span_id: "s1",
              parent_id: null,
              node_id: "ep:GET:/api/accounts",
              name: "GET /api/accounts",
              start_ns: 100,
              dur_ns: 500,
              status: "OK",
              match_tier: "route",
            },
            {
              span_id: "s2",
              parent_id: "s1",
              node_id: "ds:sqlite",
              name: "SELECT",
              start_ns: 200,
              dur_ns: 300,
              status: "OK",
              match_tier: "peer",
            },
          ],
        },
      ],
      unmatched: { span_count: 0, top_names: [] },
    };

    window.__ARCH_OVERVIEW__ = overview;
    window.__ARCH_RUNTIME__ = runtimeOverlay;
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root: Root = createRoot(container);

    try {
      await act(async () => {
        root.render(createElement(App));
      });

      // Start trace replay and test ArrowRight / ArrowLeft / Escape shortcuts.
      await act(async () => {
        useViewerStore.getState().startTrace("trace-1");
      });
      expect(useViewerStore.getState().traceSpanIndex).toBe(0);

      await act(async () => {
        window.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight" }));
      });
      expect(useViewerStore.getState().traceSpanIndex).toBe(1);

      await act(async () => {
        window.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft" }));
      });
      expect(useViewerStore.getState().traceSpanIndex).toBe(0);

      await act(async () => {
        window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
      });
      expect(useViewerStore.getState().activeTraceId).toBeNull();

      // Malformed file upload surfaces chunkError and resets input value.
      const input = container.querySelector<HTMLInputElement>('input[type="file"]')!;
      const badFile = new File(["{not-valid-json"], "bad.json", { type: "application/json" });
      await act(async () => {
        Object.defineProperty(input, "files", { configurable: true, value: [badFile] });
        input.dispatchEvent(new Event("change", { bubbles: true }));
        await new Promise((r) => setTimeout(r, 20));
      });
      expect(container.querySelector(".arch-error-banner")?.textContent).toContain("bad.json");
      expect(input.value).toBe("");
    } finally {
      await act(async () => {
        root.unmount();
      });
      container.remove();
      delete window.__ARCH_OVERVIEW__;
      delete window.__ARCH_RUNTIME__;
    }
  });
});
