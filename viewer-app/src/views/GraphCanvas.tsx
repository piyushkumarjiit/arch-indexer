import "@xyflow/react/dist/style.css";
import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ViewportPortal,
  getViewportForBounds,
  useNodesInitialized,
  useOptionsStore,
  useReactFlow,
  useViewportStore,
  type Edge,
  type Node,
  type NodeProps,
  type Rect,
} from "@xyflow/react";
import { edgeStrokeColor } from "../data/layers";
import {
  DEFAULT_NODE_HEIGHT,
  DEFAULT_NODE_WIDTH,
  layoutWithElk,
  type LayoutResult,
} from "../layout/elkWorker";
import { ChangeBadge } from "../ui/ChangeBadges";
import { runtimeHeatLevel } from "../ui/RuntimeLayer";
import type { LayerFilter, ViewEdgeData, ViewNodeData } from "../types/bundle";

const DEFAULT_ACTIVE_LAYERS: LayerFilter = {
  control: true,
  data: true,
  integration: true,
  runtime: false,
};

const DrillHandlerContext = createContext<((node: ViewNodeData) => void) | null>(null);
const RuntimeActiveContext = createContext<boolean>(false);

interface SwimlaneBox {
  partition: 0 | 1 | 2;
  label: string;
  left: number;
  top: number;
  width: number;
  height: number;
}

const SWIMLANE_LABELS: Record<0 | 1 | 2, string> = {
  0: "Used by",
  1: "Inside",
  2: "Uses",
};

function computeSwimlanes(
  nodes: ViewNodeData[],
  layout: LayoutResult | null,
): SwimlaneBox[] {
  if (!layout || layout.nodes.length === 0) return [];
  const posById = new Map(layout.nodes.map((p) => [p.id, p]));
  const rawBounds = new Map<
    0 | 1 | 2,
    { minX: number; maxX: number; minY: number; maxY: number }
  >();

  let globalMinY = Infinity;
  let globalMaxY = -Infinity;

  for (const n of nodes) {
    if (n.partition === undefined) continue;
    const pos = posById.get(n.id);
    if (!pos) continue;
    globalMinY = Math.min(globalMinY, pos.y);
    globalMaxY = Math.max(globalMaxY, pos.y + pos.height);
    const cur = rawBounds.get(n.partition);
    if (!cur) {
      rawBounds.set(n.partition, {
        minX: pos.x,
        maxX: pos.x + pos.width,
        minY: pos.y,
        maxY: pos.y + pos.height,
      });
    } else {
      cur.minX = Math.min(cur.minX, pos.x);
      cur.maxX = Math.max(cur.maxX, pos.x + pos.width);
    }
  }

  if (rawBounds.size === 0 || !Number.isFinite(globalMinY)) return [];

  const padX = 18;
  const padTop = 36;
  const padBottom = 18;
  const top = globalMinY - padTop;
  const height = Math.max(120, globalMaxY - globalMinY + padTop + padBottom);

  const partitions = ([0, 1, 2] as const).filter((p) => rawBounds.has(p));
  const padded = partitions.map((p) => {
    const b = rawBounds.get(p)!;
    return {
      partition: p,
      left: b.minX - padX,
      right: b.maxX + padX,
    };
  });

  // Prevent adjacent swimlanes from overlapping horizontally
  for (let i = 0; i < padded.length - 1; i++) {
    const cur = padded[i];
    const nxt = padded[i + 1];
    if (cur.right > nxt.left - 8) {
      const mid = (cur.right + nxt.left) / 2;
      cur.right = mid - 4;
      nxt.left = mid + 4;
    }
  }

  return padded.map((b) => ({
    partition: b.partition,
    label: SWIMLANE_LABELS[b.partition],
    left: b.left,
    top,
    width: Math.max(DEFAULT_NODE_WIDTH, b.right - b.left),
    height,
  }));
}

function ArchNodeCard({ data, selected }: NodeProps<Node<ViewNodeData & Record<string, unknown>>>) {
  const onDrillNode = useContext(DrillHandlerContext);
  const runtimeActive = useContext(RuntimeActiveContext);
  const isFold = data.kind === "fold";
  const heat = runtimeActive ? runtimeHeatLevel(data.metrics) : "none";
  const classes = [
    "arch-node-card",
    `kind-${data.kind}`,
    heat !== "none" ? `arch-node-card--rt-${heat}` : "",
    selected ? "is-selected" : "",
    data.isCurrentStep ? "is-current-step" : "",
    data.highlighted ? "is-highlighted" : "",
    data.dimmed ? "is-dimmed" : "",
    data.descriptionStale ? "is-desc-stale" : "",
    isFold ? "is-fold" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div
      className={classes}
      style={{
        width: DEFAULT_NODE_WIDTH,
        minHeight: DEFAULT_NODE_HEIGHT,
        opacity: data.dimmed ? 0.25 : data.descriptionStale ? 0.65 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} className="arch-handle" />
      <div className="arch-node-header">
        <span className="arch-node-title" title={data.label}>
          {data.label}
        </span>
        <div className="arch-node-badges">
          {data.badge && <span className="arch-badge">{data.badge}</span>}
          {data.confidence === "heuristic" && (
            <span className="arch-badge arch-badge--heuristic">approx</span>
          )}
          {data.confidence === "ambiguous" && (
            <span className="arch-badge arch-badge--ambiguous" data-testid="ambiguous-node-badge">
              ambiguous
            </span>
          )}
          {data.descriptionStale && (
            <span className="arch-badge arch-badge--stale">stale</span>
          )}
          <ChangeBadge status={data.changeStatus} />
          {data.drillable && onDrillNode && (
            <button
              type="button"
              className="arch-node-drill-btn"
              title="Drill in (Enter or double-click)"
              aria-label={`Drill into ${data.label}`}
              onClick={(ev) => {
                ev.stopPropagation();
                onDrillNode(data);
              }}
            >
              &rarr;
            </button>
          )}
        </div>
      </div>
      {data.subtitle && (
        <div className="arch-node-sub" title={data.subtitle}>
          {data.subtitle}
        </div>
      )}
      {runtimeActive && data.metrics && (
        <div className="arch-node-runtime-row" data-testid="node-runtime-metrics">
          <span
            className="arch-badge arch-badge--layer-runtime"
            data-testid="runtime-tier-badge"
          >
            {data.metrics.match_tier}
          </span>
          <span className="arch-badge">{data.metrics.p95_ms}ms</span>
          {data.metrics.error_count > 0 && (
            <span className="arch-badge arch-badge--rt-error">
              {data.metrics.error_count} err
            </span>
          )}
        </div>
      )}
      {data.descriptionSummary && (
        <div className="arch-node-desc" title={data.descriptionSummary}>
          {data.descriptionSummary}
        </div>
      )}
      <Handle type="source" position={Position.Right} className="arch-handle" />
    </div>
  );
}

const nodeTypes = {
  archCard: ArchNodeCard,
};

const BASE_MIN_ZOOM = 0.01;
const FIT_VIEW_PADDING = 0.12;

// Zoom needed to fit every node in the canvas. Very tall layouts (e.g. a hub
// part calling hundreds of parts, which ELK stacks into one layer) need less
// than BASE_MIN_ZOOM, so the canvas minZoom is lowered for that view instead of
// leaving cards outside the fit.
function zoomToFitBounds(bounds: Rect | null, width: number, height: number): number {
  if (!bounds || bounds.width <= 0 || bounds.height <= 0 || width <= 0 || height <= 0) {
    return BASE_MIN_ZOOM;
  }
  return getViewportForBounds(bounds, width, height, 0, 2, FIT_VIEW_PADDING).zoom;
}

function layoutBounds(layout: LayoutResult): Rect | null {
  if (layout.nodes.length === 0) return null;
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const n of layout.nodes) {
    minX = Math.min(minX, n.x);
    minY = Math.min(minY, n.y);
    maxX = Math.max(maxX, n.x + n.width);
    maxY = Math.max(maxY, n.y + n.height);
  }
  return { x: minX, y: minY, width: maxX - minX, height: maxY - minY };
}

function FitViewOnLayout({
  viewKey,
  layout,
  nodeCount,
  onMinZoom,
}: {
  viewKey: string;
  layout: LayoutResult | null;
  nodeCount: number;
  onMinZoom: (minZoom: number) => void;
}) {
  const { fitView, getNodes, getNodesBounds } = useReactFlow();
  const nodesInitialized = useNodesInitialized();
  const width = useViewportStore((s) => s.width);
  const height = useViewportStore((s) => s.height);
  const minZoom = useOptionsStore((s) => s.minZoom);
  useEffect(() => {
    if (!layout) return;
    const nodes = getNodes();
    const bounds =
      nodesInitialized && nodes.length > 0 ? getNodesBounds(nodes) : layoutBounds(layout);
    onMinZoom(Math.min(BASE_MIN_ZOOM, zoomToFitBounds(bounds, width, height)));
  }, [layout, width, height, nodesInitialized, nodeCount, getNodes, getNodesBounds, onMinZoom]);
  // Fit once per view/layout, again once node sizes are first measured, and
  // again if the fit-driven minZoom drops. Selecting a node rebuilds the node
  // objects, which briefly flips nodesInitialized; that must not re-fit and
  // throw away the user's pan/zoom.
  const lastFit = useRef<{
    layout: LayoutResult;
    viewKey: string;
    nodeCount: number;
    measured: boolean;
    minZoom: number;
  } | null>(null);
  useEffect(() => {
    if (!layout) return;
    const prev = lastFit.current;
    const sameView =
      prev !== null &&
      prev.layout === layout &&
      prev.viewKey === viewKey &&
      prev.nodeCount === nodeCount;
    const needsFit =
      !sameView || (nodesInitialized && !prev.measured) || minZoom < prev.minZoom;
    if (!needsFit) return;
    let cancelled = false;
    let innerRafId = 0;
    const outerRafId = requestAnimationFrame(() => {
      innerRafId = requestAnimationFrame(() => {
        if (!cancelled) {
          lastFit.current = {
            layout,
            viewKey,
            nodeCount,
            measured: nodesInitialized || (sameView && prev.measured),
            minZoom,
          };
          void fitView({
            padding: FIT_VIEW_PADDING,
            duration: 0,
            includeHiddenNodes: false,
            minZoom,
          });
        }
      });
    });
    return () => {
      cancelled = true;
      cancelAnimationFrame(outerRafId);
      if (innerRafId) cancelAnimationFrame(innerRafId);
    };
  }, [fitView, viewKey, layout, nodesInitialized, nodeCount, minZoom]);
  return null;
}

export function GraphCanvas({
  viewKey,
  nodes,
  edges,
  layers = DEFAULT_ACTIVE_LAYERS,
  selectedNodeId,
  selectedEdgeId = null,
  showSwimlanes = false,
  onSelectNode,
  onSelectEdge,
  onDrillNode,
}: {
  viewKey: string;
  nodes: ViewNodeData[];
  edges: ViewEdgeData[];
  layers?: LayerFilter;
  selectedNodeId: string | null;
  selectedEdgeId?: string | null;
  showSwimlanes?: boolean;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onDrillNode: (node: ViewNodeData) => void;
}) {
  const [layoutState, setLayoutState] = useState<{
    key: string;
    result: LayoutResult;
  } | null>(null);
  const layout = layoutState && layoutState.key === viewKey ? layoutState.result : null;
  const [minZoom, setMinZoom] = useState(BASE_MIN_ZOOM);

  useEffect(() => {
    let cancelled = false;
    setLayoutState(null);
    layoutWithElk(
      nodes.map((n) => ({
        id: n.id,
        width: DEFAULT_NODE_WIDTH,
        height: DEFAULT_NODE_HEIGHT,
        partition: n.partition,
      })),
      edges.map((e) => ({ id: e.id, source: e.source, target: e.target })),
    )
      .then((res) => {
        if (!cancelled) setLayoutState({ key: viewKey, result: res });
      })
      .catch(() => {
        if (!cancelled) {
          setLayoutState({
            key: viewKey,
            result: {
              nodes: nodes.map((n, idx) => ({
                id: n.id,
                x: (idx % 4) * (DEFAULT_NODE_WIDTH + 48),
                y: Math.floor(idx / 4) * (DEFAULT_NODE_HEIGHT + 36),
                width: DEFAULT_NODE_WIDTH,
                height: DEFAULT_NODE_HEIGHT,
              })),
              edges: [],
              width: 1000,
              height: 600,
              usedWorker: false,
            },
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [viewKey, nodes, edges]);

  const posMap = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    for (const p of layout?.nodes ?? []) {
      map.set(p.id, { x: p.x, y: p.y });
    }
    return map;
  }, [layout]);

  const swimlanes = useMemo(
    () => (showSwimlanes ? computeSwimlanes(nodes, layout) : []),
    [showSwimlanes, nodes, layout],
  );

  const rfNodes = useMemo<Array<Node<ViewNodeData & Record<string, unknown>>>>(() => {
    return nodes.map((n, idx) => {
      const pos = posMap.get(n.id) ?? {
        x: (idx % 4) * (DEFAULT_NODE_WIDTH + 40),
        y: Math.floor(idx / 4) * (DEFAULT_NODE_HEIGHT + 32),
      };
      return {
        id: n.id,
        type: "archCard",
        position: pos,
        selected: n.id === selectedNodeId,
        data: { ...n },
      };
    });
  }, [nodes, posMap, selectedNodeId]);

  const rfEdges = useMemo<Edge[]>(() => {
    return edges.map((e) => {
      const isSelected = e.id === selectedEdgeId;
      const stroke = isSelected ? "#facc15" : edgeStrokeColor(e, layers);
      const isAmbiguous = e.confidence === "ambiguous";
      const label = isAmbiguous
        ? e.label
          ? `${e.label} · ambiguous`
          : "ambiguous"
        : e.label;
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label,
        labelShowBg: Boolean(label),
        labelBgPadding: [4, 2] as [number, number],
        labelBgBorderRadius: 4,
        labelBgStyle: {
          fill: "#0f172a",
          fillOpacity: 0.92,
          stroke: "#334155",
          strokeWidth: 0.5,
        },
        labelStyle: {
          fill: "#cbd5e1",
          fontSize: 10,
          fontWeight: 500,
        },
        type: "smoothstep",
        animated: Boolean(e.highlighted || e.runtimeOnly),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
        },
        style: {
          stroke,
          strokeWidth: e.highlighted || isSelected ? 2.5 : 1.5,
          strokeDasharray:
            e.runtimeOnly || e.isDataflow
              ? "5 4"
              : e.confidence === "ambiguous"
                ? "3 3"
                : undefined,
          opacity: e.dimmed ? 0.25 : 1,
        },
      };
    });
  }, [edges, layers, selectedEdgeId]);

  if (nodes.length === 0) {
    return (
      <div className="arch-empty-canvas">
        <p>No nodes visible with the active layer/confidence filters.</p>
      </div>
    );
  }

  return (
    <RuntimeActiveContext.Provider value={Boolean(layers.runtime)}>
    <DrillHandlerContext.Provider value={onDrillNode}>
      <div
        className="arch-canvas-wrap"
        data-testid={`view-${viewKey}`}
        data-layout-ready={layout ? "true" : "false"}
      >
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          nodeTypes={nodeTypes}
          fitView
          minZoom={minZoom}
          maxZoom={2}
          nodesDraggable={false}
          nodesConnectable={false}
          zoomOnDoubleClick={false}
          onNodeClick={(_ev, node) => onSelectNode(node.id)}
          onNodeDoubleClick={(_ev, node) => {
            const vn = nodes.find((n) => n.id === node.id);
            if (vn) onDrillNode(vn);
          }}
          onEdgeClick={(_ev, edge) => onSelectEdge(edge.id)}
        >
          <FitViewOnLayout
            viewKey={viewKey}
            layout={layout}
            nodeCount={rfNodes.length}
            onMinZoom={setMinZoom}
          />
          {swimlanes.length > 0 && (
            <ViewportPortal>
              <div className="arch-swimlane-layer" aria-hidden="true">
                {swimlanes.map((lane) => (
                  <div
                    key={lane.partition}
                    className={`arch-swimlane arch-swimlane--p${lane.partition}`}
                    data-testid={`swimlane-p${lane.partition}`}
                    style={{
                      left: lane.left,
                      top: lane.top,
                      width: lane.width,
                      height: lane.height,
                    }}
                  >
                    <span className="arch-swimlane__label">{lane.label}</span>
                  </div>
                ))}
              </div>
            </ViewportPortal>
          )}
          <Background color="#1e293b" gap={20} />
          <Controls />
        </ReactFlow>
      </div>
    </DrillHandlerContext.Provider>
    </RuntimeActiveContext.Provider>
  );
}
