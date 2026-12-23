import { afterEach, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { App } from "../src/App";
import { useViewerStore } from "../src/state/store";
import type { OverviewData, OverviewHealth } from "../src/types/bundle";
import { HealthPanel, countHealthFindings } from "../src/ui/HealthPanel";

vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root | null = null;
let container: HTMLDivElement | null = null;

afterEach(async () => {
  if (root) await act(async () => root?.unmount());
  container?.remove();
  root = null;
  container = null;
  vi.restoreAllMocks();
});

const SAMPLE_HEALTH: OverviewHealth = {
  unprotected_mutating_routes: [
    { id: "ep:post_items", method: "POST", route: "/items", symbol_fqname: "server.app.create_item", file: "server/app.py", line: 12, protected_siblings: 2 },
  ],
  dead_fe_routes: [{ id: "fe:delete_old", method: "DELETE", route: "/legacy", file: "web/api.ts", line: 8 }],
  unwired_handlers: [{ id: "sym:orphan", method: "POST", route: "/orphan", symbol_fqname: "server.app.orphan_handler", file: "server/app.py", line: 24 }],
  potential_secrets: [{ file: "server/config.py", line: 4, kind: "api_key", snippet: "API_KEY = 'sk-***'" }],
  sccs: [{ modules: ["mod:a", "mod:b"], size: 2, edge_count: 2, sample_edges: [] }],
};

function makeOverviewWithHealth(): OverviewData {
  return {
    schema_version: "2.0",
    repo_name: "health-demo",
    generated_at_commit: "abc123",
    include_tests: false,
    tier_summary: { scip_files: 0, treesitter_files: 2, total_files: 2, excluded_test_files: 0, tier2_modules: [] },
    parts: [{ id: "part:server", name: "server", kind: "service", root: "server", group_ids: ["mod:a", "mod:b"], counts: { files: 2, loc: 40, entrypoints: 1, symbols: 2 }, evidence: [] }],
    groups: [
      { id: "mod:a", name: "a", part_id: "part:server", path: "server", language: "python", tier: "tree-sitter", counts: { files: 1 } },
      { id: "mod:b", name: "b", part_id: "part:server", path: "server", language: "python", tier: "tree-sitter", counts: { files: 1 } },
    ],
    boundaries: [], edges: [], flow_index: [], delta: { changed_files: [], new_files: [] }, chunks: {},
    health: SAMPLE_HEALTH,
  };
}

describe("HealthPanel and topbar badge (U-2a)", () => {
  it("counts all 5 health finding classes", () => {
    expect(countHealthFindings(null)).toBe(0);
    expect(countHealthFindings(SAMPLE_HEALTH)).toBe(5);
  });

  it("groups all 5 classes, jumps on click, and copies fix prompt", async () => {
    const onSelectNode = vi.fn();
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<HealthPanel health={SAMPLE_HEALTH} onSelectNode={onSelectNode} onClose={vi.fn()} />); });

    for (const key of ["unprotected_mutating_routes", "dead_fe_routes", "unwired_handlers", "potential_secrets", "sccs"]) {
      expect(container.querySelector(`[data-testid="health-group-${key}"]`)).not.toBeNull();
    }
    const jumpButtons = container.querySelectorAll<HTMLButtonElement>(".arch-health-jump");
    expect(jumpButtons).toHaveLength(5);
    await act(async () => jumpButtons[0].click());
    expect(onSelectNode).toHaveBeenCalledWith("ep:post_items");
    await act(async () => jumpButtons[3].click());
    expect(onSelectNode).toHaveBeenCalledWith("file:server/config.py");
    await act(async () => jumpButtons[4].click());
    expect(onSelectNode).toHaveBeenCalledWith("mod:a");

    const copyBtn = container.querySelector<HTMLButtonElement>(".arch-health-copy")!;
    await act(async () => copyBtn.click());
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0][0]).toContain("POST /items");
    expect(copyBtn.textContent).toBe("Copied");
  });

  it("renders topbar Health badge in App and toggles drawer", async () => {
    window.__ARCH_OVERVIEW__ = makeOverviewWithHealth();
    const navSpy = vi.spyOn(useViewerStore.getState(), "navigateToNodeId").mockResolvedValue(undefined);
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root!.render(<App />));

    const badge = container.querySelector<HTMLButtonElement>('[data-testid="health-badge"]');
    expect(container.querySelector('[data-testid="health-badge-count"]')?.textContent).toBe("5");
    expect(container.querySelector('[data-testid="health-drawer"]')).toBeNull();
    await act(async () => badge!.click());
    expect(container.querySelector('[data-testid="health-drawer"]')).not.toBeNull();
    await act(async () => container!.querySelector<HTMLButtonElement>(".arch-health-jump")!.click());
    expect(navSpy).toHaveBeenCalledWith("ep:post_items");
    expect(container.querySelector('[data-testid="health-drawer"]')).toBeNull();
    delete window.__ARCH_OVERVIEW__;
  });

  it("falls back to file:<path> when id lacks a viewer node prefix and handles clipboard rejection", async () => {
    const onSelectNode = vi.fn();
    const writeText = vi.fn().mockRejectedValue(new Error("permission denied"));
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const sqliteIdHealth: OverviewHealth = {
      unprotected_mutating_routes: [
        { id: "1", method: "POST", route: "/items", symbol_fqname: "server.app.create_item", file: "server/app.py", line: 12, protected_siblings: 2 },
      ],
      dead_fe_routes: [{ id: "2", method: "DELETE", route: "/legacy", file: "web/api.ts", line: 8 }],
      unwired_handlers: [{ id: "3", method: "POST", route: "/orphan", symbol_fqname: "server.app.orphan_handler", file: "server/orphan.py", line: 24 }],
      potential_secrets: [],
      sccs: [],
    };
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<HealthPanel health={sqliteIdHealth} onSelectNode={onSelectNode} onClose={vi.fn()} />); });

    const jumpButtons = container.querySelectorAll<HTMLButtonElement>(".arch-health-jump");
    expect(jumpButtons).toHaveLength(3);
    await act(async () => jumpButtons[0].click());
    await act(async () => jumpButtons[1].click());
    await act(async () => jumpButtons[2].click());
    expect(onSelectNode).toHaveBeenNthCalledWith(1, "file:server/app.py");
    expect(onSelectNode).toHaveBeenNthCalledWith(2, "file:web/api.ts");
    expect(onSelectNode).toHaveBeenNthCalledWith(3, "file:server/orphan.py");

    const copyBtn = container.querySelector<HTMLButtonElement>(".arch-health-copy")!;
    await act(async () => copyBtn.click());
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(copyBtn.textContent).toBe("Copied");
  });
});
