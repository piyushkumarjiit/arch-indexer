import { afterEach, describe, expect, it, vi } from "vitest";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { GraphCanvas } from "../src/views/GraphCanvas";
import * as elkWorker from "../src/layout/elkWorker";
import type { ViewNodeData } from "../src/types/bundle";

class ResizeObserverMock {
  observe() {}
  unobserve() {}
  disconnect() {}
}

vi.stubGlobal("ResizeObserver", ResizeObserverMock);
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const partNode: ViewNodeData = {
  id: "part:web",
  label: "web",
  kind: "part",
};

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

describe("GraphCanvas interactions", () => {
  it("drills into the node on double-click instead of swallowing it for canvas zoom", async () => {
    const onDrillNode = vi.fn();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    await act(async () => {
      root!.render(
        <GraphCanvas
          viewKey="overview"
          nodes={[partNode]}
          edges={[]}
          selectedNodeId={null}
          onSelectNode={() => {}}
          onSelectEdge={() => {}}
          onDrillNode={onDrillNode}
        />,
      );
    });

    const nodeEl = await vi.waitFor(() => {
      const el = container!.querySelector<HTMLElement>(".react-flow__node");
      if (!el) throw new Error("graph node not rendered");
      return el;
    });

    await act(async () => {
      nodeEl.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    });

    expect(onDrillNode).toHaveBeenCalledTimes(1);
    expect(onDrillNode).toHaveBeenCalledWith(partNode);
  });

  it("resets data-layout-ready to false immediately when viewKey changes", async () => {
    const resolvers: Array<(res: elkWorker.LayoutResult) => void> = [];
    const spy = vi.spyOn(elkWorker, "layoutWithElk").mockImplementation(
      (nodes) =>
        new Promise((resolve) => {
          resolvers.push((res) => resolve(res));
          void nodes;
        }),
    );
    try {
      container = document.createElement("div");
      document.body.appendChild(container);
      root = createRoot(container);

      const renderView = (viewKey: string) =>
        root!.render(
          <GraphCanvas
            viewKey={viewKey}
            nodes={[partNode]}
            edges={[]}
            selectedNodeId={null}
            onSelectNode={() => {}}
            onSelectEdge={() => {}}
            onDrillNode={() => {}}
          />,
        );

      await act(async () => {
        renderView("overview");
      });
      expect(
        container.querySelector('[data-testid="view-overview"]')?.getAttribute("data-layout-ready"),
      ).toBe("false");

      await act(async () => {
        resolvers[0]({
          nodes: [{ id: partNode.id, x: 0, y: 0, width: 228, height: 76 }],
          edges: [],
          width: 300,
          height: 150,
          usedWorker: false,
        });
      });
      expect(
        container.querySelector('[data-testid="view-overview"]')?.getAttribute("data-layout-ready"),
      ).toBe("true");

      await act(async () => {
        renderView("part:web");
      });
      expect(
        container.querySelector('[data-testid="view-part:web"]')?.getAttribute("data-layout-ready"),
      ).toBe("false");

      await act(async () => {
        resolvers[1]({
          nodes: [{ id: partNode.id, x: 10, y: 10, width: 228, height: 76 }],
          edges: [],
          width: 300,
          height: 150,
          usedWorker: false,
        });
      });
      expect(
        container.querySelector('[data-testid="view-part:web"]')?.getAttribute("data-layout-ready"),
      ).toBe("true");
    } finally {
      spy.mockRestore();
    }
  });
});
