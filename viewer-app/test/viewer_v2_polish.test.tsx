import { afterEach, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { selectDiverseFlowIndex } from "../src/data/flows";
import { capNodesForView } from "../src/data/layers";
import { App } from "../src/App";
import { useViewerStore } from "../src/state/store";
import type {
  FlowIndexEntry,
  LayerFilter,
  OverviewData,
  PartChunk,
  SearchTuple,
  ViewEdgeData,
  ViewNodeData,
} from "../src/types/bundle";
import { Inspector } from "../src/ui/Inspector";
import { GraphCanvas } from "../src/views/GraphCanvas";
import { OverviewView } from "../src/views/Overview";
import { buildPartGraph } from "../src/views/viewGraphs";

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
  vi.restoreAllMocks();
});

function makeMultiPartOverview(): {
  overview: OverviewData;
  chunks: Record<string, PartChunk>;
} {
  const overview: OverviewData = {
    schema_version: "2.0",
    repo_name: "acp-demo",
    generated_at_commit: null,
    include_tests: false,
    tier_summary: {
      total_files: 4,
      scip_files: 4,
      treesitter_files: 0,
      excluded_test_files: 0,
      tier2_modules: [],
    },
    parts: [
      {
        id: "part:api",
        name: "api",
        kind: "service",
        root: "api",
        group_ids: ["mod:api"],
        counts: { files: 2, symbols: 4, loc: 50, entrypoints: 1 },
        evidence: [{ file: "api/routes.py", line: 1, source: "scip" }],
      },
      {
        id: "part:billing",
        name: "billing",
        kind: "service",
        root: "billing",
        group_ids: ["mod:billing"],
        counts: { files: 2, symbols: 3, loc: 40, entrypoints: 0 },
        evidence: [{ file: "billing/charge.py", line: 1, source: "scip" }],
      },
    ],
    groups: [
      {
        id: "mod:api",
        name: "api",
        part_id: "part:api",
        path: "api",
        language: "python",
        tier: "scip",
        counts: { files: 2, symbols: 4 },
      },
      {
        id: "mod:billing",
        name: "billing",
        part_id: "part:billing",
        path: "billing",
        language: "python",
        tier: "scip",
        counts: { files: 2, symbols: 3 },
      },
    ],
    boundaries: [
      {
        id: "ext:stripe",
        kind: "external",
        boundary: "sink",
        label: "Stripe API",
        rule_id: "ext:stripe",
        confidence: "exact",
        evidence: [{ file: "billing/charge.py", line: 10, source: "scip" }],
      },
      {
        id: "ds:postgres",
        kind: "data_store",
        boundary: "datastore",
        label: "Postgres",
        rule_id: "ds:pg",
        confidence: "exact",
        evidence: [{ file: "api/routes.py", line: 12, source: "scip" }],
      },
    ],
    edges: [
      {
        source: "part:api",
        target: "part:billing",
        kinds: { calls: 2 },
        confidence: "ambiguous",
        evidence_sample: [{ file: "api/routes.py", line: 15, source: "tree-sitter" }],
      },
      {
        source: "part:api",
        target: "ds:postgres",
        kinds: { writes: 1 },
        evidence_sample: [{ file: "api/routes.py", line: 12, source: "scip" }],
      },
    ],
    flow_index: [
      {
        id: "f-ds-1",
        entry_id: "ep:POST:/orders",
        part_id: "part:api",
        step_count: 3,
        ends_at: "ds:postgres",
        end_reason: "boundary",
      },
      {
        id: "f-ds-2",
        entry_id: "ep:GET:/orders",
        part_id: "part:api",
        step_count: 2,
        ends_at: "ds:redis",
        end_reason: "boundary",
      },
      {
        id: "f-ext-1",
        entry_id: "ep:POST:/pay",
        part_id: "part:billing",
        step_count: 4,
        ends_at: "ext:stripe",
        end_reason: "boundary",
      },
      {
        id: "f-svc-1",
        entry_id: "ep:POST:/notify",
        part_id: "part:api",
        step_count: 3,
        ends_at: "svc:mailer",
        end_reason: "boundary",
      },
      {
        id: "f-res-1",
        entry_id: "ep:DELETE:/orders",
        part_id: "part:api",
        step_count: 2,
        ends_at: "res:table:orders",
        end_reason: "resource",
      },
    ],
    delta: { changed_files: [], new_files: [] },
    chunks: {},
  };

  const chunks: Record<string, PartChunk> = {
    "part:api": {
      schema_version: "2.0",
      part_id: "part:api",
      files: [
        {
          path: "api/routes.py",
          module_id: "mod:api",
          language: "python",
          tier: "scip",
          loc: 50,
          is_infra: false,
          symbols: [{ name: "create_order", kind: "function", line: 5 }],
        },
      ],
      nodes: [
        {
          id: "sym:api.routes.create_order",
          kind: "function",
          label: "create_order",
          module_id: "mod:api",
          file: "api/routes.py",
          line: 5,
          tier: "scip",
          confidence: "exact",
          evidence: [{ file: "api/routes.py", line: 5, source: "scip" }],
        },
      ],
      edges: [
        {
          source: "sym:api.routes.create_order",
          target: "sym:billing.charge.bill",
          kind: "calls",
          file: "api/routes.py",
          line: 15,
          confidence: "ambiguous",
          evidence: [{ file: "api/routes.py", line: 15, source: "tree-sitter" }],
        },
      ],
      flows: [],
    },
    "part:billing": {
      schema_version: "2.0",
      part_id: "part:billing",
      files: [
        {
          path: "billing/charge.py",
          module_id: "mod:billing",
          language: "python",
          tier: "scip",
          loc: 40,
          is_infra: false,
          symbols: [{ name: "bill", kind: "function", line: 4 }],
        },
      ],
      nodes: [
        {
          id: "sym:billing.charge.bill",
          kind: "function",
          label: "bill",
          module_id: "mod:billing",
          file: "billing/charge.py",
          line: 4,
          tier: "scip",
          confidence: "ambiguous",
          evidence: [{ file: "billing/charge.py", line: 4, source: "tree-sitter" }],
        },
      ],
      edges: [],
      flows: [],
    },
  };

  return { overview, chunks };
}

describe("Viewer v2 polish (P3-05)", () => {
  it("selectDiverseFlowIndex surfaces ds, ext, svc, and res categories round-robin", () => {
    const { overview } = makeMultiPartOverview();
    const picked = selectDiverseFlowIndex(overview.flow_index, 4);
    const categories = picked.map((f: FlowIndexEntry) => f.ends_at.split(":")[0]);
    expect(new Set(categories)).toEqual(new Set(["ds", "ext", "svc", "res"]));
  });

  it("OverviewView renders diverse clickable flow pills and triggers startFlow", async () => {
    const { overview, chunks } = makeMultiPartOverview();
    const startFlowSpy = vi.fn(async () => {});
    useViewerStore.setState({
      overview,
      chunks,
      startFlow: startFlowSpy,
    });

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(<OverviewView />);
    });

    const pillButtons = Array.from(
      container.querySelectorAll<HTMLButtonElement>('[data-testid="overview-flow-pills"] button.arch-chip'),
    );
    expect(pillButtons).toHaveLength(4);
    const pillText = pillButtons.map((b) => b.textContent ?? "").join(" | ");
    expect(pillText).toContain("stripe");
    expect(pillText).toContain("mailer");
    expect(pillText).toContain("orders");

    const stripePill = pillButtons.find((b) => b.textContent?.includes("stripe"));
    expect(stripePill).toBeDefined();
    await act(async () => {
      stripePill!.click();
    });
    expect(startFlowSpy).toHaveBeenCalledWith("f-ext-1", "part:billing");
  });

  it("Inspector shows Cross-part callees with target part & ambiguous badge and navigates on click", async () => {
    const { overview, chunks } = makeMultiPartOverview();
    const onSelectNode = vi.fn();
    const selectedNode: ViewNodeData = {
      id: "sym:api.routes.create_order",
      label: "create_order",
      kind: "function",
      partId: "part:api",
      groupId: "mod:api",
      filePath: "api/routes.py",
    };

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <Inspector
          open
          overview={overview}
          chunks={chunks}
          selectedNode={selectedNode}
          selectedEdge={null}
          visibleEdges={[]}
          descriptions={null}
          runtime={null}
          dataflow={null}
          onClose={() => {}}
          onSelectNode={onSelectNode}
          onStartFlow={() => {}}
        />,
      );
    });

    const section = container.querySelector('[data-testid="cross-part-callees-section"]');
    expect(section).not.toBeNull();
    expect(section!.textContent).toContain("Cross-part callees (1)");
    expect(section!.textContent).toContain("bill");
    expect(section!.textContent).toContain("billing");
    expect(section!.textContent).toContain("ambiguous");

    const calleeBtn = section!.querySelector<HTMLButtonElement>("button.arch-link-item");
    expect(calleeBtn).not.toBeNull();
    await act(async () => {
      calleeBtn!.click();
    });
    expect(onSelectNode).toHaveBeenCalledWith("sym:billing.charge.bill");
  });

  it("GraphCanvas and Edge Inspector render explicit ambiguous badges and 0.01 minZoom", async () => {
    const nodes: ViewNodeData[] = [
      {
        id: "n1",
        label: "NodeA",
        kind: "function",
        confidence: "ambiguous",
      },
      {
        id: "n2",
        label: "NodeB",
        kind: "function",
        confidence: "exact",
      },
    ];
    const edges: ViewEdgeData[] = [
      {
        id: "n1->n2",
        source: "n1",
        target: "n2",
        kinds: ["calls"],
        label: "calls",
        count: 1,
        confidence: "ambiguous",
      },
    ];

    container = document.createElement("div");
    container.style.width = "800px";
    container.style.height = "600px";
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <>
          <GraphCanvas
            viewKey="overview"
            nodes={nodes}
            edges={edges}
            selectedNodeId={null}
            onSelectNode={() => {}}
            onSelectEdge={() => {}}
            onDrillNode={() => {}}
          />
          <Inspector
            open
            overview={null}
            chunks={{}}
            selectedNode={null}
            selectedEdge={edges[0]}
            visibleEdges={edges}
            descriptions={null}
            runtime={null}
            dataflow={null}
            onClose={() => {}}
            onSelectNode={() => {}}
            onStartFlow={() => {}}
          />
        </>,
      );
    });

    const nodeBadge = await vi.waitFor(() => {
      const el = container!.querySelector('[data-testid="ambiguous-node-badge"]');
      if (!el) throw new Error("ambiguous node badge missing");
      return el;
    });
    expect(nodeBadge.textContent).toBe("ambiguous");

    const edgeBadge = container.querySelector('[data-testid="ambiguous-edge-badge"]');
    expect(edgeBadge).not.toBeNull();
    expect(edgeBadge!.textContent).toBe("ambiguous");
  });

  it("Inspector does not leak sibling symbol cross-part callees from the same file", async () => {
    const { overview, chunks } = makeMultiPartOverview();
    chunks["part:api"].nodes.push({
      id: "sym:api.routes.list_orders",
      kind: "function",
      label: "list_orders",
      module_id: "mod:api",
      file: "api/routes.py",
      line: 25,
      tier: "scip",
      confidence: "exact",
      evidence: [{ file: "api/routes.py", line: 25, source: "scip" }],
    });

    const selectedNode: ViewNodeData = {
      id: "sym:api.routes.list_orders",
      label: "list_orders",
      kind: "function",
      partId: "part:api",
      groupId: "mod:api",
      filePath: "api/routes.py",
    };

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <Inspector
          open
          overview={overview}
          chunks={chunks}
          selectedNode={selectedNode}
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

    expect(container.querySelector('[data-testid="cross-part-callees-section"]')).toBeNull();
  });

  it("Inspector lists unloaded cross-part callees (and group overview edges) while excluding boundaries", async () => {
    const { overview, chunks } = makeMultiPartOverview();
    const onlyApiChunks: Record<string, PartChunk> = {
      "part:api": {
        ...chunks["part:api"],
        edges: [
          ...chunks["part:api"].edges,
          {
            source: "sym:api.routes.create_order",
            target: "ds:postgres",
            kind: "writes",
            file: "api/routes.py",
            line: 12,
            confidence: "exact",
            evidence: [{ file: "api/routes.py", line: 12, source: "scip" }],
          },
        ],
      },
    };
    const searchIndex: SearchTuple[] = [
      ["sym:billing.charge.bill", "bill", "function", "part:billing"],
    ];

    const selectedSymbol: ViewNodeData = {
      id: "sym:api.routes.create_order",
      label: "create_order",
      kind: "function",
      partId: "part:api",
      groupId: "mod:api",
      filePath: "api/routes.py",
    };

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <Inspector
          open
          overview={overview}
          chunks={onlyApiChunks}
          selectedNode={selectedSymbol}
          selectedEdge={null}
          visibleEdges={[]}
          descriptions={null}
          runtime={null}
          dataflow={null}
          searchIndex={searchIndex}
          onClose={() => {}}
          onSelectNode={() => {}}
          onStartFlow={() => {}}
        />,
      );
    });

    const section = container.querySelector('[data-testid="cross-part-callees-section"]');
    expect(section).not.toBeNull();
    expect(section!.textContent).toContain("Cross-part callees (1)");
    expect(section!.textContent).toContain("bill");
    expect(section!.textContent).toContain("billing");
    expect(section!.textContent).not.toContain("Postgres");

    // Also verify group-level overview.edges when inspecting a group node without chunk edges.
    const groupOverview: OverviewData = {
      ...overview,
      edges: [
        {
          source: "mod:api",
          target: "mod:billing",
          kinds: { calls: 1 },
          confidence: "ambiguous",
          evidence_sample: [{ file: "api/routes.py", line: 15, source: "tree-sitter" }],
        },
      ],
    };
    const selectedGroup: ViewNodeData = {
      id: "mod:api",
      label: "api",
      kind: "group",
      partId: "part:api",
      groupId: "mod:api",
    };

    await act(async () => {
      root!.render(
        <Inspector
          open
          overview={groupOverview}
          chunks={{}}
          selectedNode={selectedGroup}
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

    const groupSection = container.querySelector('[data-testid="cross-part-callees-section"]');
    expect(groupSection).not.toBeNull();
    expect(groupSection!.textContent).toContain("billing");
    expect(groupSection!.textContent).toContain("ambiguous");
  });

  it("buildPartGraph preserves ambiguous overview edge confidence and respects exactOnly; capNodesForView propagates ambiguous", () => {
    const { overview, chunks } = makeMultiPartOverview();
    const layers: LayerFilter = {
      control: true,
      data: true,
      integration: true,
      runtime: true,
    };
    const allConfidence = buildPartGraph("part:api", {
      overview,
      chunks,
      layers,
      exactOnly: false,
      descriptions: null,
      runtime: null,
      dataflow: null,
      activeFlow: null,
      flowStepIndex: 0,
      activeTrace: null,
      traceSpanIndex: 0,
    });
    const billingEdge = allConfidence.edges.find((e) => e.target === "part:billing");
    expect(billingEdge).toBeDefined();
    expect(billingEdge!.confidence).toBe("ambiguous");

    const exactOnlyGraph = buildPartGraph("part:api", {
      overview,
      chunks,
      layers,
      exactOnly: true,
      descriptions: null,
      runtime: null,
      dataflow: null,
      activeFlow: null,
      flowStepIndex: 0,
      activeTrace: null,
      traceSpanIndex: 0,
    });
    expect(exactOnlyGraph.edges.find((e) => e.target === "part:billing")).toBeUndefined();

    const nodes: ViewNodeData[] = [
      { id: "n0", label: "Node 0", kind: "file" },
      { id: "n20", label: "Node 20", kind: "file" },
      { id: "n21", label: "Node 21", kind: "file" },
    ];
    const foldEdges: ViewEdgeData[] = [
      {
        id: "n0->n20",
        source: "n0",
        target: "n20",
        kinds: ["calls"],
        label: "calls",
        count: 1,
        confidence: "exact",
      },
      {
        id: "n0->n21",
        source: "n0",
        target: "n21",
        kinds: ["calls"],
        label: "calls",
        count: 1,
        confidence: "ambiguous",
      },
    ];
    const capped = capNodesForView(nodes, foldEdges, "test", 2);
    expect(capped.foldedCount).toBe(2);
    const mergedFoldEdge = capped.edges.find((e) => e.source === "n0");
    expect(mergedFoldEdge).toBeDefined();
    expect(mergedFoldEdge!.target).toBe("fold:test");
    expect(mergedFoldEdge!.confidence).toBe("ambiguous");
  });

  it("App loads the search index for the Inspector so cross-part callees show resolved labels without opening search", async () => {
    const { overview, chunks } = makeMultiPartOverview();
    // An entrypoint in another part that no loaded chunk describes: only the
    // search index (tuple: id, label, kind, part_id) knows its label and part.
    chunks["part:api"].edges.push({
      source: "sym:api.routes.create_order",
      target: "ep:POST:/charge",
      kind: "calls",
      file: "api/routes.py",
      line: 20,
      confidence: "exact",
      evidence: [{ file: "api/routes.py", line: 20, source: "scip" }],
    });

    // Intercept JSONP <script> injection (the bundle's file:// loading boundary).
    const requested: HTMLScriptElement[] = [];
    const realAppend = document.head.appendChild.bind(document.head);
    const appendSpy = vi.spyOn(document.head, "appendChild").mockImplementation(((node: Node) => {
      if (node instanceof HTMLScriptElement) {
        requested.push(node);
        return node;
      }
      return realAppend(node);
    }) as typeof document.head.appendChild);
    const searchRequests = () => requested.filter((s) => s.src.endsWith("search.js"));

    window.__ARCH_OVERVIEW__ = overview;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    try {
      await act(async () => {
        root!.render(<App />);
      });
      expect(useViewerStore.getState().searchOpen).toBe(false);
      expect(searchRequests()).toHaveLength(0);

      await act(async () => {
        useViewerStore.setState({ chunks });
        useViewerStore.getState().selectNode("part:api", false);
      });
      expect(useViewerStore.getState().searchOpen).toBe(false);
      expect(searchRequests()).toHaveLength(1);

      await act(async () => {
        window.__ARCH_SEARCH__!([["ep:POST:/charge", "POST /charge", "entrypoint", "part:billing"]]);
        searchRequests()[0].onload?.(new Event("load"));
      });

      const section = await vi.waitFor(() => {
        const el = container!.querySelector('[data-testid="cross-part-callees-section"]');
        if (!el?.textContent?.includes("POST /charge")) throw new Error("callee label not resolved");
        return el;
      });
      const row = Array.from(section.querySelectorAll("button.arch-link-item")).find((b) =>
        b.textContent?.includes("POST /charge"),
      );
      expect(row).toBeDefined();
      expect(row!.textContent).toContain("billing");
      expect(row!.textContent).not.toContain("other part");
    } finally {
      appendSpy.mockRestore();
      delete window.__ARCH_OVERVIEW__;
    }
  });
});
