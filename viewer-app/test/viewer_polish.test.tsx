import { readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { seedCachedChunk } from "../src/data/chunks";
import { useViewerStore } from "../src/state/store";
import type { OverviewData, PartChunk } from "../src/types/bundle";
import { Inspector } from "../src/ui/Inspector";
import { GraphCanvas } from "../src/views/GraphCanvas";
import { buildOverviewGraph, buildPartGraph } from "../src/views/viewGraphs";

class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}

vi.stubGlobal("ResizeObserver", ResizeObserverMock);
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root | null = null;
let container: HTMLDivElement | null = null;

afterEach(async () => {
  if (root) {
    await act(async () => root?.unmount());
  }
  container?.remove();
  root = null;
  container = null;
});

function makeOverviewAndChunk(): { overview: OverviewData; chunk: PartChunk } {
  const overview: OverviewData = {
    schema_version: "2.0",
    repo_name: "demo",
    generated_at_commit: null,
    include_tests: false,
    tier_summary: {
      total_files: 1,
      scip_files: 1,
      treesitter_files: 0,
      excluded_test_files: 0,
      tier2_modules: [],
    },
    parts: [
      {
        id: "part:server",
        name: "server",
        kind: "service",
        root: "server",
        group_ids: ["mod:server"],
        counts: { files: 1, symbols: 2, loc: 20, entrypoints: 1 },
        evidence: [{ file: "server/app.ts", line: 1, source: "scip" }],
      },
    ],
    groups: [
      {
        id: "mod:server",
        name: "server",
        part_id: "part:server",
        path: "server",
        language: "typescript",
        tier: "scip",
        counts: { files: 1, symbols: 2 },
      },
    ],
    boundaries: [
      {
        id: "ds:sqlite",
        kind: "data_store",
        boundary: "datastore",
        label: "SQLite",
        rule_id: "test:sqlite",
        confidence: "exact",
        evidence: [{ file: "server/app.ts", line: 5, source: "scip" }],
      },
    ],
    edges: [
      {
        source: "part:server",
        target: "ds:sqlite",
        kinds: { writes: 1 },
        evidence_sample: [{ file: "server/app.ts", line: 5, source: "scip" }],
      },
    ],
    flow_index: [
      {
        id: "flow-1",
        entry_id: "ep:DELETE:/api/accounts/:id",
        part_id: "part:server",
        step_count: 3,
        ends_at: "res:table:accounts",
        end_reason: "boundary",
      },
      {
        id: "flow-2",
        entry_id: "ep:DELETE:/api/accounts/:id",
        part_id: "part:server",
        step_count: 3,
        ends_at: "res:table:alert_state",
        end_reason: "boundary",
      },
      {
        id: "flow-3",
        entry_id: "ep:DELETE:/api/accounts/:id",
        part_id: "part:server",
        step_count: 3,
        ends_at: "res:table:alerts",
        end_reason: "boundary",
      },
    ],
    chunks: {
      "part:server": { file: "server.js", bytes: 100, sha256: "abc" },
    },
    delta: { changed_files: [], new_files: [] },
  };

  const chunk: PartChunk = {
    schema_version: "2.0",
    part_id: "part:server",
    files: [
      {
        path: "server/app.ts",
        module_id: "mod:server",
        language: "typescript",
        tier: "scip",
        loc: 20,
        is_infra: false,
        symbols: [],
      },
    ],
    nodes: [
      {
        id: "ep:DELETE:/api/accounts/:id",
        label: "DELETE /api/accounts/:id",
        kind: "entrypoint",
        module_id: "mod:server",
        file: "server/app.ts",
        line: 10,
        tier: "scip",
        confidence: "heuristic",
        evidence: [{ file: "server/app.ts", line: 10, source: "scip" }],
      },
    ],
    edges: [
      {
        source: "mod:server",
        target: "ds:sqlite",
        kind: "writes",
        file: "server/app.ts",
        line: 5,
        tier: "scip",
        confidence: "exact",
        evidence: [{ file: "server/app.ts", line: 5, source: "scip" }],
      },
    ],
    flows: [
      {
        id: "flow-1",
        entry_id: "ep:DELETE:/api/accounts/:id",
        steps: [
          { node_id: "ep:DELETE:/api/accounts/:id", edge_kind: null, file: "server/app.ts", line: 10 },
          { node_id: "sym:deleteAccount", edge_kind: "calls", file: "server/app.ts", line: 11 },
          { node_id: "res:table:accounts", edge_kind: "writes", file: "server/app.ts", line: 12 },
        ],
        ends_at: "res:table:accounts",
        end_reason: "boundary",
      },
      {
        id: "flow-2",
        entry_id: "ep:DELETE:/api/accounts/:id",
        steps: [
          { node_id: "ep:DELETE:/api/accounts/:id", edge_kind: null, file: "server/app.ts", line: 10 },
          { node_id: "sym:deleteAccount", edge_kind: "calls", file: "server/app.ts", line: 11 },
          { node_id: "res:table:alert_state", edge_kind: "writes", file: "server/app.ts", line: 13 },
        ],
        ends_at: "res:table:alert_state",
        end_reason: "boundary",
      },
      {
        id: "flow-3",
        entry_id: "ep:DELETE:/api/accounts/:id",
        steps: [
          { node_id: "ep:DELETE:/api/accounts/:id", edge_kind: null, file: "server/app.ts", line: 10 },
          { node_id: "sym:deleteAccount", edge_kind: "calls", file: "server/app.ts", line: 11 },
          { node_id: "res:table:alerts", edge_kind: "writes", file: "server/app.ts", line: 14 },
        ],
        ends_at: "res:table:alerts",
        end_reason: "boundary",
      },
    ],
  };

  return { overview, chunk };
}

describe("Viewer polish fixes (1-5)", () => {
  it("layers node cards above edge interaction paths and prevents Inspector badge clipping in CSS", () => {
    const css = readFileSync(path.resolve(__dirname, "../src/styles.css"), "utf-8");
    expect(css).toContain(".arch-canvas-wrap .react-flow__edges");
    expect(css).toContain(".arch-canvas-wrap .react-flow__nodes");
    expect(css).toContain("z-index: 1;");
    expect(css).toContain("z-index: 2;");
    expect(css).toContain(".arch-link-item > .arch-badge");
    expect(css).toContain("flex-shrink: 0;");
  });

  it("re-resolves Inspector selection on drillToPart instead of keeping parent part:* with zero edges", async () => {
    const { overview, chunk } = makeOverviewAndChunk();
    seedCachedChunk(chunk);
    useViewerStore.getState().initFromOverview(overview);
    useViewerStore.setState({ chunks: { "part:server": chunk } });
    useViewerStore.getState().selectNode("part:server");

    await useViewerStore.getState().drillToPart("part:server");

    const next = useViewerStore.getState();
    expect(next.level).toBe("part");
    expect(next.selectedNodeId).toBe("mod:server");
    expect(next.selectedNodeId).not.toBe("part:server");
  });

  it("disambiguates fan-out flow chips in Inspector with their ends_at target", async () => {
    const { overview, chunk } = makeOverviewAndChunk();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <Inspector
          open={true}
          overview={overview}
          chunks={{ "part:server": chunk }}
          selectedNode={{
            id: "ep:DELETE:/api/accounts/:id",
            label: "DELETE /api/accounts/:id",
            kind: "entrypoint",
          }}
          selectedEdge={null}
          visibleEdges={[]}
          descriptions={null}
          runtime={null}
          dataflow={null}
          onClose={() => {}}
          onSelectNode={() => {}}
          onStartFlow={() => {}}
        />,
      );
    });

    const buttons = Array.from(container.querySelectorAll<HTMLButtonElement>(".arch-link-item"));
    const labels = buttons.map((b) => b.textContent ?? "");
    expect(labels.some((l) => l.includes("-> accounts (3 steps)"))).toBe(true);
    expect(labels.some((l) => l.includes("-> alert_state (3 steps)"))).toBe(true);
    expect(labels.some((l) => l.includes("-> alerts (3 steps)"))).toBe(true);
  });

  it("uses singular '1 file' instead of '1 files' in Overview and Part card subtitles", () => {
    const { overview, chunk } = makeOverviewAndChunk();
    const opts = {
      overview,
      chunks: { "part:server": chunk },
      layers: { control: true, data: true, integration: true, runtime: false },
      exactOnly: false,
      runtime: null,
      dataflow: null,
      activeFlow: null,
      flowStepIndex: 0,
    };
    const ov = buildOverviewGraph(opts);
    const partCard = ov.nodes.find((n) => n.id === "part:server");
    expect(partCard?.subtitle).toBe("service · 1 file");

    const pv = buildPartGraph("part:server", opts);
    const grpCard = pv.nodes.find((n) => n.id === "mod:server");
    expect(grpCard?.subtitle).toBe("typescript · 1 file");
  });

  it("renders GraphCanvas with edges, settles layout, and routes node/edge clicks", async () => {
    const onSelectNode = vi.fn();
    const onSelectEdge = vi.fn();
    const onDrillNode = vi.fn();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <GraphCanvas
          viewKey="overview"
          nodes={[
            { id: "part:server", label: "server", kind: "service", drillable: true },
            { id: "ds:sqlite", label: "SQLite", kind: "datastore" },
          ]}
          edges={[
            {
              id: "part:server->ds:sqlite",
              source: "part:server",
              target: "ds:sqlite",
              kinds: ["writes"],
              count: 1,
              label: "writes (1)",
            },
          ]}
          selectedNodeId={null}
          onSelectNode={onSelectNode}
          onSelectEdge={onSelectEdge}
          onDrillNode={onDrillNode}
        />,
      );
    });

    await vi.waitFor(() => {
      const wrap = container!.querySelector<HTMLElement>('.arch-canvas-wrap[data-layout-ready="true"]');
      if (!wrap) throw new Error("layout not ready");
      return wrap;
    });

    const nodeEl = container.querySelector<HTMLElement>(".react-flow__node");
    expect(nodeEl).not.toBeNull();
    await act(async () => {
      nodeEl!.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(onSelectNode).toHaveBeenCalledWith("part:server");
  });
});
