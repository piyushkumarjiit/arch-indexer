import { useMemo, useState } from "react";
import { diversifyFlows, shortFlowTarget } from "../data/flows";
import { layerForEdgeKind } from "../data/layers";
import type {
  ChunkFileRow,
  ChunkNode,
  DataflowData,
  DescriptionsData,
  Evidence,
  FlowIndexEntry,
  OverviewData,
  PartChunk,
  RuntimeErrorFrame,
  RuntimeOverlayData,
  SearchTuple,
  ViewEdgeData,
  ViewNodeData,
} from "../types/bundle";
import { ChangeBadge, getFileChangeStatus } from "./ChangeBadges";
import {
  DataFlowPathsSection,
  matchDataflowForEdge,
  matchDataflowForNode,
} from "./DataFlowLayer";

import { ALLOWED_EDITOR_URL_SCHEMES, buildEditorHref } from "./editorUrl";

export { ALLOWED_EDITOR_URL_SCHEMES, buildEditorHref };

function formatEvidenceCitation(ev: Evidence): string {
  return `${ev.file}:${ev.line}`;
}

interface CrossPartCallee {
  targetId: string;
  targetLabel: string;
  targetPartId: string;
  targetPartName: string;
  kinds: string[];
  hasAmbiguous: boolean;
}

function computeCrossPartCallees(
  node: ViewNodeData,
  overview: OverviewData | null,
  chunks: Record<string, PartChunk>,
  searchIndex?: SearchTuple[] | null,
): CrossPartCallee[] {
  if (!overview) return [];

  const partNameById = new Map(overview.parts.map((p) => [p.id, p.name]));
  const boundaryIds = new Set(overview.boundaries.map((b) => b.id));
  const isBoundaryTarget = (id: string): boolean =>
    boundaryIds.has(id) ||
    id.startsWith("ds:") ||
    id.startsWith("ext:") ||
    id.startsWith("svc:") ||
    id.startsWith("res:");

  const nodePartMap = new Map<string, string>();
  const labelMap = new Map<string, string>();
  if (searchIndex) {
    for (const tuple of searchIndex) {
      const [id, label, , partId] = tuple;
      if (label) labelMap.set(id, label);
      if (partId) nodePartMap.set(id, partId);
    }
  }
  for (const p of overview.parts) {
    nodePartMap.set(p.id, p.id);
    labelMap.set(p.id, p.name);
  }
  for (const g of overview.groups) {
    nodePartMap.set(g.id, g.part_id);
    labelMap.set(g.id, g.name);
  }
  const groupNodeIds = new Set<string>();
  const fileNodeIds = new Set<string>();
  const isFileNode =
    node.kind === "file" || node.kind === "infra_file" || node.id.startsWith("file:");
  const targetFilePath = isFileNode
    ? (node.filePath ?? (node.id.startsWith("file:") ? node.id.slice(5) : undefined))
    : undefined;

  for (const [pid, chunk] of Object.entries(chunks)) {
    const chunkPartId = chunk.part_id || pid;
    for (const f of chunk.files) {
      nodePartMap.set(`file:${f.path}`, chunkPartId);
    }
    for (const cn of chunk.nodes) {
      const resolvedPart =
        overview.groups.find((g) => g.id === cn.module_id)?.part_id ?? chunkPartId;
      nodePartMap.set(cn.id, resolvedPart);
      labelMap.set(cn.id, cn.label);
      if (node.kind === "group" && cn.module_id === node.id) {
        groupNodeIds.add(cn.id);
      }
      if (targetFilePath && cn.file === targetFilePath) {
        fileNodeIds.add(cn.id);
      }
    }
  }

  const currentPartId = node.partId ?? nodePartMap.get(node.id);
  if (!currentPartId) return [];

  const agg = new Map<
    string,
    { targetPartId: string; kinds: Set<string>; hasAmbiguous: boolean }
  >();
  const addTarget = (
    targetId: string,
    kinds: Iterable<string>,
    isAmbiguous: boolean,
  ) => {
    if (isBoundaryTarget(targetId)) return;
    const targetPartId = nodePartMap.get(targetId) ?? "";
    if (targetPartId === currentPartId) return;
    let entry = agg.get(targetId);
    if (!entry) {
      entry = { targetPartId, kinds: new Set(), hasAmbiguous: false };
      agg.set(targetId, entry);
    }
    for (const k of kinds) entry.kinds.add(k);
    if (isAmbiguous) entry.hasAmbiguous = true;
  };

  if (node.id === currentPartId || node.kind === "group") {
    for (const oe of overview.edges) {
      if (node.id === currentPartId) {
        const srcPart = nodePartMap.get(oe.source) ?? oe.source;
        if (srcPart !== currentPartId) continue;
      } else if (oe.source !== node.id) {
        continue;
      }
      addTarget(oe.target, Object.keys(oe.kinds), oe.confidence === "ambiguous");
    }
  }

  const isPartInspect = node.id === currentPartId;
  for (const chunk of Object.values(chunks)) {
    for (const ce of chunk.edges) {
      const matchesSource =
        ce.source === node.id ||
        (isPartInspect && nodePartMap.get(ce.source) === currentPartId) ||
        (node.kind === "group" && groupNodeIds.has(ce.source)) ||
        (Boolean(targetFilePath) &&
          (ce.file === targetFilePath || fileNodeIds.has(ce.source)));
      if (!matchesSource) continue;
      addTarget(ce.target, [ce.kind], ce.confidence === "ambiguous");
    }
  }

  return Array.from(agg.entries())
    .map(([targetId, info]) => ({
      targetId,
      targetLabel: labelMap.get(targetId) ?? targetId,
      targetPartId: info.targetPartId,
      targetPartName: info.targetPartId
        ? (partNameById.get(info.targetPartId) ?? info.targetPartId)
        : "other part",
      kinds: Array.from(info.kinds).sort(),
      hasAmbiguous: info.hasAmbiguous,
    }))
    .sort((a, b) => a.targetId.localeCompare(b.targetId));
}

function resolveFallbackNode(
  nodeId: string | null,
  overview: OverviewData | null,
  chunks: Record<string, PartChunk>,
): ViewNodeData | null {
  if (!nodeId || !overview) return null;
  const part = overview.parts.find((p) => p.id === nodeId);
  if (part) {
    return {
      id: part.id,
      label: part.name,
      kind: part.kind,
      partId: part.id,
      drillable: true,
      evidence: part.evidence,
    };
  }
  const grp = overview.groups.find((g) => g.id === nodeId);
  if (grp) {
    return {
      id: grp.id,
      label: grp.name,
      kind: "group",
      tier: grp.tier,
      partId: grp.part_id,
      groupId: grp.id,
      drillable: true,
    };
  }
  const boundary = overview.boundaries.find((b) => b.id === nodeId);
  if (boundary) {
    return {
      id: boundary.id,
      label: boundary.label,
      kind: boundary.boundary,
      badge: boundary.kind,
      confidence: boundary.confidence,
      drillable: false,
      evidence: boundary.evidence,
    };
  }
  if (nodeId.startsWith("file:")) {
    const filePath = nodeId.slice(5);
    for (const [pid, chunk] of Object.entries(chunks)) {
      const f = chunk.files.find((row) => row.path === filePath);
      if (f) {
        return {
          id: nodeId,
          label: f.path.split("/").pop() || f.path,
          kind: f.is_infra ? "infra_file" : "file",
          badge: f.tier,
          tier: f.tier,
          drillable: true,
          partId: pid,
          groupId: f.module_id,
          filePath: f.path,
          evidence: [{ file: f.path, line: 1, source: f.tier }],
        };
      }
    }
  }
  for (const [pid, chunk] of Object.entries(chunks)) {
    const cn = chunk.nodes.find((n) => n.id === nodeId);
    if (cn) {
      return {
        id: cn.id,
        label: cn.label,
        kind: cn.kind,
        badge: cn.tier,
        tier: cn.tier,
        confidence: cn.confidence,
        drillable: true,
        partId: pid,
        groupId: cn.module_id,
        filePath: cn.file,
        symbolId: cn.id,
        evidence: cn.evidence,
      };
    }
  }
  return null;
}

export function Inspector({
  open,
  overview,
  chunks,
  selectedNode,
  selectedNodeId,
  selectedEdge,
  visibleEdges,
  descriptions,
  runtime,
  dataflow,
  searchIndex,
  focusedFrame,
  onClose,
  onSelectNode,
  onDrillNode,
  onStartFlow,
  onJumpToFrame,
}: {
  open: boolean;
  overview: OverviewData | null;
  chunks: Record<string, PartChunk>;
  selectedNode: ViewNodeData | null;
  selectedNodeId?: string | null;
  selectedEdge: ViewEdgeData | null;
  visibleEdges: ViewEdgeData[];
  descriptions: DescriptionsData | null;
  runtime: RuntimeOverlayData | null;
  dataflow: DataflowData | null;
  searchIndex?: SearchTuple[] | null;
  focusedFrame?: RuntimeErrorFrame | null;
  onClose: () => void;
  onSelectNode: (nodeId: string) => void;
  onDrillNode?: (node: ViewNodeData) => void;
  onStartFlow: (flowId: string, partId?: string) => void;
  onJumpToFrame?: (frame: RuntimeErrorFrame) => void;
}) {
  const [copiedCitation, setCopiedCitation] = useState<string | null>(null);
  const [foldedFilter, setFoldedFilter] = useState("");

  const resolvedNode = useMemo(
    () => selectedNode ?? resolveFallbackNode(selectedNodeId ?? null, overview, chunks),
    [selectedNode, selectedNodeId, overview, chunks],
  );

  const foldedItems = useMemo(() => {
    const ids = resolvedNode?.foldedIds ?? [];
    if (ids.length === 0) return [];
    const labelById = new Map<string, string>();
    if (overview) {
      for (const p of overview.parts) labelById.set(p.id, p.name);
      for (const g of overview.groups) labelById.set(g.id, g.name);
      for (const b of overview.boundaries) labelById.set(b.id, b.label);
    }
    for (const c of Object.values(chunks)) {
      for (const n of c.nodes) labelById.set(n.id, n.label);
    }
    const q = foldedFilter.trim().toLowerCase();
    return ids
      .map((id) => ({ id, label: labelById.get(id) ?? id }))
      .filter((item) => !q || item.label.toLowerCase().includes(q) || item.id.toLowerCase().includes(q));
  }, [resolvedNode?.foldedIds, overview, chunks, foldedFilter]);

  if (!open) return null;

  const copyCitation = async (text: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setCopiedCitation(text);
      setTimeout(() => setCopiedCitation((cur) => (cur === text ? null : cur)), 1500);
    } catch {
      setCopiedCitation(text);
    }
  };

  if (selectedEdge && !resolvedNode && !focusedFrame) {
    const edgeDataflow = matchDataflowForEdge(dataflow, selectedEdge, overview, chunks);
    const kindEntries = Object.entries(
      selectedEdge.kindCounts && Object.keys(selectedEdge.kindCounts).length > 0
        ? selectedEdge.kindCounts
        : Object.fromEntries(selectedEdge.kinds.map((k) => [k, selectedEdge.kinds.length === 1 ? selectedEdge.count : 1])),
    ).sort((a, b) => a[0].localeCompare(b[0]));
    const runtimeEdgeKey = selectedEdge.id.endsWith("#runtime")
      ? selectedEdge.id.slice(0, -"#runtime".length)
      : selectedEdge.id;
    const runtimeEdgeMetric = runtime?.edge_metrics?.[runtimeEdgeKey] ?? null;

    return (
      <aside className="arch-inspector" aria-label="Edge inspector" data-testid="edge-inspector">
        <div className="arch-inspector-header">
          <strong>Edge Inspector</strong>
          <button type="button" className="arch-icon-btn" onClick={onClose} aria-label="Close inspector">
            &times;
          </button>
        </div>
        <div className="arch-inspector-body">
          <div className="arch-detail-block">
            <div className="arch-detail-label">Connection</div>
            <div className="arch-detail-mono">
              {selectedEdge.source} &rarr; {selectedEdge.target}
            </div>
          </div>
          <div className="arch-detail-block">
            <div className="arch-detail-label">
              Kinds &amp; Layer Breakdown ({selectedEdge.count} total)
            </div>
            <div className="arch-tag-row">
              {kindEntries.map(([kind, cnt]) => {
                const layer = layerForEdgeKind(kind);
                return (
                  <span key={kind} className={`arch-badge arch-badge--layer-${layer}`}>
                    {kind}: {cnt}
                  </span>
                );
              })}
              {selectedEdge.confidence && (
                <span
                  className={`arch-badge arch-badge--${selectedEdge.confidence}`}
                  data-testid={selectedEdge.confidence === "ambiguous" ? "ambiguous-edge-badge" : undefined}
                >
                  {selectedEdge.confidence === "heuristic" ? "approx (heuristic)" : selectedEdge.confidence}
                </span>
              )}
              {selectedEdge.runtimeOnly && (
                <span className="arch-badge arch-badge--layer-runtime" data-testid="runtime-only-edge-badge">
                  runtime_only
                </span>
              )}
            </div>
          </div>
          {runtimeEdgeMetric && (
            <div className="arch-detail-block" data-testid="edge-runtime-section">
              <div className="arch-detail-label">
                Runtime Edge{" "}
                <span className="arch-badge arch-badge--layer-runtime">
                  {runtimeEdgeMetric.match_tier}
                </span>
              </div>
              <div className="arch-detail-text">
                {runtimeEdgeMetric.span_count} spans &middot; {runtimeEdgeMetric.error_count} errors &middot; p95{" "}
                {runtimeEdgeMetric.p95_ms} ms
              </div>
            </div>
          )}
          {selectedEdge.evidence && selectedEdge.evidence.length > 0 && (
            <div className="arch-detail-block">
              <div className="arch-detail-label">Evidence ({selectedEdge.evidence.length})</div>
              <div className="arch-evidence-list">
                {selectedEdge.evidence.map((ev, idx) => {
                  const cite = formatEvidenceCitation(ev);
                  const href = buildEditorHref(ev, overview?.editor_url);
                  return (
                    <div key={`${cite}-${idx}`} className="arch-evidence-row">
                      {href ? (
                        <a href={href} className="arch-evidence-cite">{cite}</a>
                      ) : (
                        <span className="arch-evidence-cite">{cite}</span>
                      )}
                      <button
                        type="button"
                        className="arch-mini-btn"
                        onClick={() => copyCitation(cite)}
                      >
                        {copiedCitation === cite ? "Copied" : "Copy"}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
          <DataFlowPathsSection
            edges={edgeDataflow}
            editorUrl={overview?.editor_url}
            onCopyCitation={copyCitation}
            copiedCitation={copiedCitation}
          />
        </div>
      </aside>
    );
  }

  const focusedFrameBlock = focusedFrame ? (
    <div className="arch-detail-block arch-focused-frame" data-testid="inspector-focused-frame">
      <div className="arch-detail-label">Exception Frame</div>
      {focusedFrame.fqname && (
        <div className="arch-detail-mono">{focusedFrame.fqname}</div>
      )}
      {(() => {
        const ev: Evidence = {
          file: focusedFrame.file,
          line: focusedFrame.line,
          source: "runtime",
        };
        const cite = formatEvidenceCitation(ev);
        const href = buildEditorHref(ev, overview?.editor_url);
        return (
          <div className="arch-evidence-row">
            {href ? (
              <a href={href} className="arch-evidence-cite">
                {cite}
              </a>
            ) : (
              <span className="arch-evidence-cite">{cite}</span>
            )}
            <button
              type="button"
              className="arch-mini-btn"
              onClick={() => copyCitation(cite)}
            >
              {copiedCitation === cite ? "Copied" : "Copy"}
            </button>
          </div>
        );
      })()}
    </div>
  ) : null;

  if (!resolvedNode) {
    if (!focusedFrameBlock) return null;
    return (
      <aside className="arch-inspector" aria-label="Inspector" data-testid="node-inspector">
        <div className="arch-inspector-header">
          <strong>Inspector</strong>
          <div className="arch-inspector-header-actions">
            <button type="button" className="arch-icon-btn" onClick={onClose} aria-label="Close inspector">
              &times;
            </button>
          </div>
        </div>
        <div className="arch-inspector-body">{focusedFrameBlock}</div>
      </aside>
    );
  }

  const desc = descriptions?.entries?.[resolvedNode.id] ?? null;
  const runtimeMetric = runtime?.node_metrics?.[resolvedNode.id] ?? resolvedNode.metrics ?? null;

  let chunkNode: ChunkNode | undefined;
  let chunkFile: ChunkFileRow | undefined;
  let owningChunk: PartChunk | undefined;
  const targetFilePath =
    resolvedNode.filePath ??
    (resolvedNode.id.startsWith("file:") ? resolvedNode.id.slice(5) : undefined);
  for (const c of Object.values(chunks)) {
    if (!chunkNode) {
      const found = c.nodes.find((n) => n.id === resolvedNode.id);
      if (found) {
        chunkNode = found;
        owningChunk = c;
      }
    }
    if (!chunkFile && targetFilePath) {
      const foundFile = c.files.find((f) => f.path === targetFilePath);
      if (foundFile) {
        chunkFile = foundFile;
        owningChunk = c;
      }
    }
  }

  const incoming = visibleEdges.filter((e) => e.target === resolvedNode.id);
  const outgoing = visibleEdges.filter((e) => e.source === resolvedNode.id);
  const crossPartCallees = computeCrossPartCallees(
    resolvedNode,
    overview,
    chunks,
    searchIndex,
  );

  const rawFlowsThrough: Array<{
    id: string;
    partId?: string;
    entryId: string;
    endsAt: string;
    stepCount: number;
    endReason: string;
  }> = [];
  if (overview) {
    const addedFlowIds = new Set<string>();
    for (const chunk of Object.values(chunks)) {
      for (const fl of chunk.flows) {
        if (
          fl.entry_id === resolvedNode.id ||
          fl.ends_at === resolvedNode.id ||
          fl.steps.some((s) => s.node_id === resolvedNode.id)
        ) {
          addedFlowIds.add(fl.id);
          rawFlowsThrough.push({
            id: fl.id,
            partId: chunk.part_id,
            entryId: fl.entry_id,
            endsAt: fl.ends_at,
            stepCount: fl.steps.length,
            endReason: fl.end_reason,
          });
        }
      }
    }
    for (const fi of overview.flow_index as FlowIndexEntry[]) {
      if (addedFlowIds.has(fi.id)) continue;
      if (fi.entry_id === resolvedNode.id || fi.ends_at === resolvedNode.id || fi.part_id === resolvedNode.id) {
        rawFlowsThrough.push({
          id: fi.id,
          partId: fi.part_id,
          entryId: fi.entry_id,
          endsAt: fi.ends_at,
          stepCount: fi.step_count,
          endReason: fi.end_reason,
        });
      }
    }
  }

  const diverseFlowsThrough = diversifyFlows(
    rawFlowsThrough,
    (fl) => fl.entryId,
    (fl) => fl.endsAt,
  );

  const shortTargetCounts = new Map<string, number>();
  for (const fl of diverseFlowsThrough) {
    const shortKey = `${fl.entryId}\0${shortFlowTarget(fl.endsAt)}`;
    shortTargetCounts.set(shortKey, (shortTargetCounts.get(shortKey) ?? 0) + 1);
  }

  const flowsThrough = diverseFlowsThrough.map((fl) => {
    const stepLabel = `${fl.stepCount} ${fl.stepCount === 1 ? "step" : "steps"}`;
    const hasTarget = Boolean(fl.endsAt && fl.endsAt !== fl.entryId);
    const shortTgt = shortFlowTarget(fl.endsAt);
    const shortCollides = (shortTargetCounts.get(`${fl.entryId}\0${shortTgt}`) ?? 0) > 1;
    const targetSuffix = hasTarget
      ? ` -> ${shortCollides ? fl.endsAt : shortTgt}`
      : "";
    return {
      id: fl.id,
      partId: fl.partId,
      label: `${fl.entryId}${targetSuffix} (${stepLabel})`,
      title: hasTarget ? `${fl.entryId} -> ${fl.endsAt} (${stepLabel})` : `${fl.entryId} (${stepLabel})`,
      endReason: fl.endReason,
    };
  });

  const relatedDataflow = matchDataflowForNode(dataflow, resolvedNode, overview, chunks);

  const fileChange = getFileChangeStatus(
    resolvedNode.filePath ?? resolvedNode.evidence?.[0]?.file,
    overview?.delta,
  );
  const part = resolvedNode.partId
    ? overview?.parts.find((p) => p.id === resolvedNode.partId)
    : undefined;
  const group = resolvedNode.groupId
    ? overview?.groups.find((g) => g.id === resolvedNode.groupId)
    : undefined;

  return (
    <aside className="arch-inspector" aria-label="Node inspector" data-testid="inspector">
      <div className="arch-inspector-header">
        <strong>Inspector</strong>
        <div className="arch-inspector-header-actions">
          {resolvedNode.drillable && onDrillNode && (
            <button
              type="button"
              className="arch-mini-btn arch-btn--primary"
              data-testid="inspector-drill-btn"
              onClick={() => onDrillNode(resolvedNode)}
            >
              Drill in &rarr;
            </button>
          )}
          <button type="button" className="arch-icon-btn" onClick={onClose} aria-label="Close inspector">
            &times;
          </button>
        </div>
      </div>
      <div className="arch-inspector-body">
        {focusedFrameBlock}
        <div className="arch-detail-block">
          <div className="arch-inspector-title">{resolvedNode.label}</div>
          <div className="arch-detail-mono">{resolvedNode.id}</div>
          <div className="arch-tag-row">
            <span className="arch-badge">{resolvedNode.kind}</span>
            {resolvedNode.tier && (
              <span className={`arch-badge arch-badge--tier-${resolvedNode.tier}`}>
                {resolvedNode.tier}
              </span>
            )}
            {resolvedNode.confidence && (
              <span className={`arch-badge arch-badge--${resolvedNode.confidence}`}>
                {resolvedNode.confidence === "heuristic"
                  ? "approx (heuristic)"
                  : resolvedNode.confidence}
              </span>
            )}
            <ChangeBadge status={resolvedNode.changeStatus ?? fileChange} />
          </div>
        </div>

        {resolvedNode.kind === "fold" && resolvedNode.foldedIds && resolvedNode.foldedIds.length > 0 && (
          <div className="arch-detail-block" data-testid="folded-items-section">
            <div className="arch-detail-label">
              Folded Items ({resolvedNode.foldedIds.length})
            </div>
            {resolvedNode.foldedIds.length > 6 && (
              <input
                type="text"
                className="arch-folded-filter"
                placeholder="Filter folded items..."
                value={foldedFilter}
                onChange={(e) => setFoldedFilter(e.target.value)}
              />
            )}
            <div className="arch-folded-list">
              {foldedItems.length === 0 ? (
                <span className="arch-detail-muted">No folded items match</span>
              ) : (
                foldedItems.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className="arch-link-item"
                    onClick={() => onSelectNode(item.id)}
                  >
                    <span className="arch-link-item__label">{item.label}</span>
                    <span className="arch-badge">Jump</span>
                  </button>
                ))
              )}
            </div>
          </div>
        )}

        {(part || group) && (
          <div className="arch-detail-block">
            <div className="arch-detail-label">Part / Group</div>
            <div className="arch-detail-text">
              {part ? part.name : "—"} {group ? `/ ${group.name}` : ""}
            </div>
          </div>
        )}

        {(desc || chunkNode?.docstring) && (
          <div className="arch-detail-block">
            <div className="arch-detail-label">
              Description
              {desc?.status === "stale" && (
                <span className="arch-badge arch-badge--stale" data-testid="desc-stale-badge">
                  stale
                </span>
              )}
              {desc?.verified_by && (
                <span className="arch-badge" data-testid="desc-verified-badge">
                  {desc.verified_by.verdict} ({desc.verified_by.judge_model})
                </span>
              )}
            </div>
            {desc ? (
              <div className={`arch-description ${desc.status === "stale" ? "is-stale" : ""}`}>
                <div className="arch-detail-text">{desc.summary}</div>
                {desc.details && <div className="arch-detail-muted">{desc.details}</div>}
                {desc.citations.length > 0 && (
                  <div className="arch-desc-citations">
                    {desc.citations.map((c) => (
                      <span key={c} className="arch-badge">
                        {c}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <pre className="arch-docstring">{chunkNode?.docstring}</pre>
            )}
          </div>
        )}

        {(chunkNode?.kind === "entrypoint" || resolvedNode.kind === "entrypoint") && (
          <div className="arch-detail-block" data-testid="endpoint-card">
            <div className="arch-detail-label">Endpoint Card</div>
            <div className="arch-detail-mono">
              {chunkNode?.metadata
                ? `${String(chunkNode.metadata.method || chunkNode.metadata.kind || "entry")} ${String(
                    chunkNode.metadata.route || chunkNode.symbol || chunkNode.label,
                  )}`
                : chunkNode?.symbol || resolvedNode.label}
            </div>
          </div>
        )}

        {chunkFile && (resolvedNode.kind === "file" || resolvedNode.kind === "infra_file") && (
          <div className="arch-detail-block" data-testid="file-card">
            <div className="arch-detail-label">
              File Signatures ({chunkFile.symbols.length})
            </div>
            <div className="arch-detail-muted">
              {chunkFile.language} &middot; {chunkFile.loc} loc &middot; {chunkFile.tier}
            </div>
            {chunkFile.symbols.length > 0 && (
              <div className="arch-file-symbols">
                {chunkFile.symbols.slice(0, 20).map((sym) => {
                  const symNode = owningChunk?.nodes.find(
                    (n) =>
                      n.file === chunkFile.path &&
                      (n.symbol === sym.name || n.label === sym.name) &&
                      n.docstring,
                  );
                  return (
                    <div key={`${sym.name}:${sym.line}`} className="arch-file-sym-row">
                      <div className="arch-detail-mono">
                        {sym.kind} {sym.name} (L{sym.line})
                      </div>
                      {symNode?.docstring && (
                        <div className="arch-detail-muted">{symNode.docstring}</div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {runtimeMetric && (
          <div className="arch-detail-block" data-testid="inspector-runtime-section">
            <div className="arch-detail-label">
              Runtime{" "}
              <span
                className="arch-badge arch-badge--layer-runtime"
                data-testid="inspector-runtime-tier"
              >
                {runtimeMetric.match_tier}
              </span>
            </div>
            <div className="arch-detail-text">
              {runtimeMetric.span_count} spans &middot; {runtimeMetric.error_count} errors &middot; p50{" "}
              {runtimeMetric.p50_ms} ms &middot; p95 {runtimeMetric.p95_ms} ms
            </div>
            {runtimeMetric.top_exceptions && runtimeMetric.top_exceptions.length > 0 && (
              <div className="arch-links-list" data-testid="inspector-top-exceptions">
                {runtimeMetric.top_exceptions.map(([excType, cnt]) => (
                  <div key={excType} className="arch-evidence-row">
                    <span className="arch-detail-mono">{excType}</span>
                    <span className="arch-badge arch-badge--rt-error">{cnt}</span>
                  </div>
                ))}
              </div>
            )}
            {runtimeMetric.error_frames && runtimeMetric.error_frames.length > 0 && (
              <div className="arch-evidence-list" data-testid="inspector-error-frames">
                {runtimeMetric.error_frames.map((fr, idx) => {
                  const ev: Evidence = {
                    file: fr.file,
                    line: fr.line,
                    source: "runtime",
                  };
                  const cite = formatEvidenceCitation(ev);
                  const href = buildEditorHref(ev, overview?.editor_url);
                  return (
                    <div key={`${cite}-${idx}`} className="arch-evidence-row">
                      {onJumpToFrame ? (
                        <button
                          type="button"
                          className="arch-link-btn arch-evidence-cite"
                          data-testid="inspector-error-frame-jump"
                          title={fr.fqname ? `${fr.fqname} (${cite})` : cite}
                          onClick={() => onJumpToFrame(fr)}
                        >
                          {cite}
                        </button>
                      ) : href ? (
                        <a href={href} className="arch-evidence-cite">{cite}</a>
                      ) : (
                        <span className="arch-evidence-cite">{cite}</span>
                      )}
                      {onJumpToFrame && href && (
                        <a href={href} className="arch-mini-btn">
                          Open
                        </a>
                      )}
                      <button
                        type="button"
                        className="arch-mini-btn"
                        onClick={() => copyCitation(cite)}
                      >
                        {copiedCitation === cite ? "Copied" : "Copy"}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        <DataFlowPathsSection
          edges={relatedDataflow}
          editorUrl={overview?.editor_url}
          onCopyCitation={copyCitation}
          copiedCitation={copiedCitation}
        />

        <div className="arch-detail-block">
          <div className="arch-detail-label">Incoming ({incoming.length})</div>
          <div className="arch-links-list">
            {incoming.length === 0 ? (
              <span className="arch-detail-muted">None in current view</span>
            ) : (
              incoming.map((e) => (
                <button
                  key={e.id}
                  type="button"
                  className="arch-link-item"
                  onClick={() => onSelectNode(e.source)}
                >
                  <span>&larr; {e.source}</span>
                  <span className="arch-badge">{e.kinds.join(", ")}</span>
                  {e.confidence === "ambiguous" && (
                    <span className="arch-badge arch-badge--ambiguous">ambiguous</span>
                  )}
                </button>
              ))
            )}
          </div>
        </div>

        <div className="arch-detail-block">
          <div className="arch-detail-label">Outgoing ({outgoing.length})</div>
          <div className="arch-links-list">
            {outgoing.length === 0 ? (
              <span className="arch-detail-muted">None in current view</span>
            ) : (
              outgoing.map((e) => (
                <button
                  key={e.id}
                  type="button"
                  className="arch-link-item"
                  onClick={() => onSelectNode(e.target)}
                >
                  <span>&rarr; {e.target}</span>
                  <span className="arch-badge">{e.kinds.join(", ")}</span>
                  {e.confidence === "ambiguous" && (
                    <span className="arch-badge arch-badge--ambiguous">ambiguous</span>
                  )}
                </button>
              ))
            )}
          </div>
        </div>

        {crossPartCallees.length > 0 && (
          <div className="arch-detail-block" data-testid="cross-part-callees-section">
            <div className="arch-detail-label">
              Cross-part callees ({crossPartCallees.length})
            </div>
            <div className="arch-links-list">
              {crossPartCallees.map((callee) => (
                <button
                  key={callee.targetId}
                  type="button"
                  className="arch-link-item"
                  onClick={() => onSelectNode(callee.targetId)}
                >
                  <span>&rarr; {callee.targetLabel}</span>
                  <span className="arch-tag-row">
                    <span className="arch-badge">{callee.targetPartName}</span>
                    <span className="arch-badge">{callee.kinds.join(", ")}</span>
                    {callee.hasAmbiguous && (
                      <span className="arch-badge arch-badge--ambiguous">ambiguous</span>
                    )}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        {flowsThrough.length > 0 && (
          <div className="arch-detail-block">
            <div className="arch-detail-label">Flows ({flowsThrough.length})</div>
            <div className="arch-links-list">
              {flowsThrough.map((fl) => (
                <button
                  key={fl.id}
                  type="button"
                  className="arch-link-item"
                  title={fl.title}
                  onClick={() => onStartFlow(fl.id, fl.partId)}
                >
                  <span>{fl.label}</span>
                  <span className="arch-badge">{fl.endReason}</span>
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="arch-detail-block">
          <div className="arch-detail-label">
            Evidence ({resolvedNode.evidence?.length ?? 0})
          </div>
          <div className="arch-evidence-list">
            {!resolvedNode.evidence || resolvedNode.evidence.length === 0 ? (
              <span className="arch-detail-muted">No direct evidence</span>
            ) : (
              resolvedNode.evidence.map((ev, idx) => {
                const cite = formatEvidenceCitation(ev);
                const href = buildEditorHref(ev, overview?.editor_url);
                return (
                  <div key={`${cite}-${idx}`} className="arch-evidence-row">
                    {href ? (
                      <a href={href} className="arch-evidence-cite">
                        {cite}
                      </a>
                    ) : (
                      <span className="arch-evidence-cite">{cite}</span>
                    )}
                    <button
                      type="button"
                      className="arch-mini-btn"
                      onClick={() => copyCitation(cite)}
                    >
                      {copiedCitation === cite ? "Copied" : "Copy"}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </aside>
  );
}
