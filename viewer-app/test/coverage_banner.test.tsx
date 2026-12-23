// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { clearChunkCache } from "../src/data/chunks";
import { useViewerStore } from "../src/state/store";
import type { CoverageDiagnostic, OverviewData } from "../src/types/bundle";

class ResizeObserverMock { observe() {} unobserve() {} disconnect() {} }
vi.stubGlobal("ResizeObserver", ResizeObserverMock);
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function makeOverview(coverageDiagnostics?: CoverageDiagnostic[]): OverviewData {
  return {
    schema_version: "2.0",
    repo_name: "cov-demo",
    generated_at_commit: "abc1234",
    include_tests: false,
    tier_summary: { scip_files: 2, treesitter_files: 0, total_files: 2, excluded_test_files: 0, tier2_modules: [] },
    parts: [{ id: "part:web", name: "web", kind: "ui", root: "web", group_ids: ["mod:web"], counts: { files: 2, loc: 80, entrypoints: 0, symbols: 2 }, evidence: [] }],
    groups: [{ id: "mod:web", name: "web", part_id: "part:web", path: "web", language: "typescript", tier: "scip", counts: { files: 2 } }],
    boundaries: [],
    edges: [],
    flow_index: [],
    delta: { changed_files: [], new_files: [] },
    chunks: {},
    coverage_diagnostics: coverageDiagnostics,
  };
}

describe("CoverageBanner (U-2b)", () => {
  let container: HTMLDivElement | null = null;
  let root: Root | null = null;

  beforeEach(() => { window.__ARCH_OVERVIEW__ = undefined; });
  afterEach(() => {
    clearChunkCache();
    if (root) { act(() => { root!.unmount(); }); root = null; }
    container?.remove();
    container = null;
  });

  it("renders nothing when coverage_diagnostics is absent or empty", async () => {
    useViewerStore.getState().initFromOverview(makeOverview([]));
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<App />); });
    expect(container.querySelector('[data-testid="coverage-banner"]')).toBeNull();
  });

  it("shows structured coverage warnings and skipped-file counts without blocking canvas", async () => {
    const diags: CoverageDiagnostic[] = [
      { unit_id: "mod:web", reason: "unsupported_framework", framework: "sveltekit", manifest_evidence: { file: "web/package.json", line: 4 } },
      { unit_id: "mod:web", reason: "file_scan_skipped", file: "web/dist/vendor.js", size_bytes: 2_097_152, limit_bytes: 1_048_576, phase: "repository_stores" },
      { unit_id: "mod:api", reason: "low_route_coverage", framework: "fastapi" },
    ];
    useViewerStore.getState().initFromOverview(makeOverview(diags));
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<App />); });

    const banner = container.querySelector('[data-testid="coverage-banner"]');
    expect(banner).not.toBeNull();
    expect(container.querySelector(".arch-main")?.contains(banner!)).toBe(false);

    const summary = container.querySelector('[data-testid="coverage-summary"]')!.textContent;
    expect(summary).toContain("1 unsupported framework");
    expect(summary).toContain("1 skipped file");
    expect(summary).toContain("1 coverage warning");

    expect(container.querySelector('[data-testid="coverage-details"]')).toBeNull();
    await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="coverage-toggle-btn"]')!.click(); });

    expect(container.querySelectorAll('[data-testid="coverage-item"]')).toHaveLength(3);
    const detailsText = container.querySelector('[data-testid="coverage-details"]')!.textContent;
    expect(detailsText).toContain("sveltekit");
    expect(detailsText).toContain("web/package.json:4");
    expect(detailsText).toContain("web/dist/vendor.js");
    expect(detailsText).toContain("2.0 MB > 1.0 MB");
    expect(detailsText).toContain("Low route coverage");

    await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="coverage-collapse-btn"]')!.click(); });
    const pill = container.querySelector<HTMLButtonElement>('[data-testid="coverage-pill"]');
    expect(pill).not.toBeNull();
    expect(pill!.textContent).toContain("3 Coverage");
    await act(async () => { pill!.click(); });
    expect(container.querySelector('[data-testid="coverage-summary"]')).not.toBeNull();
  });

  it("focuses valid graph targets, falls back to file:<path>, and renders non-navigable unit_ids as labels", async () => {
    const diags: CoverageDiagnostic[] = [
      { unit_id: "mod:web", reason: "unsupported_framework", framework: "sveltekit" },
      { unit_id: "typescript:root", reason: "file_scan_skipped", file: "web/dist/vendor.js" },
      { unit_id: "repo", reason: "low_route_coverage", framework: "fastapi" },
    ];
    useViewerStore.getState().initFromOverview(makeOverview(diags));
    const navSpy = vi.fn().mockResolvedValue(undefined);
    useViewerStore.setState({ navigateToNodeId: navSpy });

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<App />); });
    await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="coverage-toggle-btn"]')!.click(); });

    const items = container.querySelectorAll('[data-testid="coverage-item"]');
    expect(items).toHaveLength(3);

    const modBtn = items[0].querySelector<HTMLButtonElement>("button.arch-coverage-unit-btn");
    expect(modBtn?.textContent).toBe("mod:web");
    await act(async () => { modBtn!.click(); });
    expect(navSpy).toHaveBeenCalledWith("mod:web");

    const fileBtn = items[1].querySelector<HTMLButtonElement>("button.arch-coverage-unit-btn");
    expect(fileBtn?.textContent).toBe("typescript:root");
    await act(async () => { fileBtn!.click(); });
    expect(navSpy).toHaveBeenCalledWith("file:web/dist/vendor.js");

    expect(items[2].querySelector("button.arch-coverage-unit-btn")).toBeNull();
    expect(items[2].querySelector(".arch-coverage-unit-label")?.textContent).toBe("repo");
    expect(navSpy).toHaveBeenCalledTimes(2);
  });

  it("ignores non-array coverage_diagnostics and malformed entries without crashing", async () => {
    useViewerStore.getState().initFromOverview(makeOverview({ bad: true } as unknown as CoverageDiagnostic[]));
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => { root!.render(<App />); });
    expect(container.querySelector('[data-testid="coverage-banner"]')).toBeNull();

    const malformed = [null, "bad", { unit_id: "repo" }] as unknown as CoverageDiagnostic[];
    await act(async () => {
      useViewerStore.getState().initFromOverview(makeOverview(malformed));
    });
    expect(container.querySelector('[data-testid="coverage-banner"]')).not.toBeNull();
    await act(async () => { container!.querySelector<HTMLButtonElement>('[data-testid="coverage-toggle-btn"]')!.click(); });
    const items = container.querySelectorAll('[data-testid="coverage-item"]');
    expect(items).toHaveLength(1);
    expect(items[0].querySelector(".arch-coverage-reason")?.textContent).toBe("unknown");
  });
});
