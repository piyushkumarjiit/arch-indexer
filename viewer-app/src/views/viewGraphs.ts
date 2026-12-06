import {
  capNodesForView,
  filterKindsByLayers,
  isBoundaryVisibleInLayers,
  isEdgeVisibleInLayers,
  MAX_FILE_SYMBOLS,
  MAX_GROUP_FILES,
  passesConfidenceFilter,
} from "../data/layers";
import {
  getFileChangeStatus,
  getGroupChangeStatus,
  getPartChangeStatus,
} from "../ui/ChangeBadges";
import { projectRuntimeNodeMetrics } from "../ui/RuntimeLayer";
import { sortTraceSpans } from "../ui/TraceReplay";
import {
  formatDataflowEdgeLabel,
  resolveDataflowSourceLocation,
} from "../ui/DataFlowLayer";
import type {
  ChunkEdge,
  ChunkFlow,
  ChunkNode,
  DataflowData,
  DescriptionsData,
  LayerFilter,
  OverviewData,
  OverviewEdge,
  PartChunk,
  RuntimeOverlayData,
  RuntimeTrace,
  ViewEdgeData,
  ViewNodeData,
} from "../types/bundle";

export interface ViewGraphInput {
  nodes: ViewNodeData[];
  edges: ViewEdgeData[];
  foldedCount: number;
}

export interface ViewBuildOptions {
  overview: OverviewData;
  chunks: Record<string, PartChunk>;
  layers: LayerFilter;
  exactOnly: boolean;
  runtime: RuntimeOverlayData | null;
  dataflow: DataflowData | null;
  descriptions?: DescriptionsData | null;
  activeFlow: ChunkFlow | null;
  flowStepIndex: number;
  activeTrace?: RuntimeTrace | null;
  traceSpanIndex?: number;
}

function applyDescriptionsToNodes(
  nodes: ViewNodeData[],
  descriptions?: DescriptionsData | null,
): void {
  if (!descriptions?.entries) return;
  for (const n of nodes) {
    const entry = descriptions.entries[n.id];
    if (!entry) continue;
    n.descriptionSummary = entry.summary;
    n.descriptionStale = entry.status === "stale";
  }
}

/** Split a file-view symbol id (``sym:<path>:<name>:<line>``) into its parts. */
export function parseFileSymbolId(symbolId: string): [string, string, string] {
  const body = symbolId.startsWith("sym:") ? symbolId.slice(4) : symbolId;
  const lineSep = body.lastIndexOf(":");
  if (lineSep < 0) return [body, "", ""];
  const line = body.slice(lineSep + 1);
  const nameSep = body.lastIndexOf(":", lineSep - 1);
  if (nameSep < 0) return [body.slice(0, lineSep), "", line];
  return [body.slice(0, nameSep), body.slice(nameSep + 1, lineSep), line];
}

function mergeEdgeIntoMap(
  map: Map<string, ViewEdgeData>,
  edge: ViewEdgeData,
): void {
  const incomingCounts: Record<string, number> = edge.kindCounts
    ? { ...edge.kindCounts }
    : Object.fromEntries(
        edge.kinds.map((k) => [k, edge.kinds.length === 1 ? edge.count : 1]),
      );

  const existing = map.get(edge.id);
  if (!existing) {
    map.set(edge.id, {
      ...edge,
      kinds: [...edge.kinds].sort(),
      kindCounts: incomingCounts,
      evidence: edge.evidence ? [...edge.evidence] : [],
    });
    return;
  }
  const kindSet = new Set([...existing.kinds, ...edge.kinds]);
  existing.kinds = Array.from(kindSet).sort();
  const mergedCounts: Record<string, number> = { ...(existing.kindCounts ?? {}) };
  for (const [k, v] of Object.entries(incomingCounts)) {
    mergedCounts[k] = (mergedCounts[k] ?? 0) + v;
  }
  existing.kindCounts = mergedCounts;
  existing.count += edge.count;
  existing.isDataflow = Boolean(existing.isDataflow || edge.isDataflow);
  if (edge.confidence === "ambiguous") {
    existing.confidence = "ambiguous";
  }
  if (existing.evidence && edge.evidence) {
    for (const ev of edge.evidence) {
      if (existing.evidence.length >= 3) break;
      existing.evidence.push(ev);
    }
  }
  existing.label =
    existing.count > 1
      ? `${existing.kinds.join(", ")} (${existing.count})`
      : edge.label || existing.label || existing.kinds.join(", ");
}

type FlowStepResolver = (nodeId: string) => string | undefined;

function applyFlowDimming(
  nodes: ViewNodeData[],
  edges: ViewEdgeData[],
  activeFlow: ChunkFlow | null,
  flowStepIndex: number,
  resolveStepNode: FlowStepResolver,
): void {
  if (!activeFlow || activeFlow.steps.length === 0) return;
  const stepEntityIds = activeFlow.steps.map((step) => resolveStepNode(step.node_id));
  const stepNodeIds = new Set(stepEntityIds.filter((id): id is string => id !== undefined));
  const currentStepId =
    stepEntityIds[Math.max(0, Math.min(stepEntityIds.length - 1, flowStepIndex))];

  const stepEdges = new Set<string>();
  for (let i = 0; i < stepEntityIds.length - 1; i++) {
    const source = stepEntityIds[i];
    const target = stepEntityIds[i + 1];
    if (source !== undefined && target !== undefined && source !== target) {
      stepEdges.add(`${source}->${target}`);
    }
  }

  for (const n of nodes) {
    const inFlow = stepNodeIds.has(n.id);
    n.isCurrentStep = n.id === currentStepId;
    n.highlighted = inFlow;
    n.dimmed = !inFlow;
  }

  for (const e of edges) {
    const inFlow = stepEdges.has(`${e.source}->${e.target}`);
    e.highlighted = inFlow;
    e.dimmed = !inFlow;
  }
}

function applyTraceDimming(
  nodes: ViewNodeData[],
  edges: ViewEdgeData[],
  activeTrace: RuntimeTrace | null | undefined,
  traceSpanIndex: number | undefined,
  resolveSpanNode: FlowStepResolver,
): void {
  if (!activeTrace || activeTrace.spans.length === 0) return;
  const sortedSpans = sortTraceSpans(activeTrace.spans);
  const clampedIdx = Math.max(0, Math.min(sortedSpans.length - 1, traceSpanIndex ?? 0));
  const spanEntityById = new Map<string, string>();
  const traceNodeIds = new Set<string>();
  for (const sp of sortedSpans) {
    const entity = sp.node_id ? resolveSpanNode(sp.node_id) : undefined;
    if (entity) {
      spanEntityById.set(sp.span_id, entity);
      traceNodeIds.add(entity);
    }
  }
  const currentSpan = sortedSpans[clampedIdx];
  const currentEntityId = currentSpan?.node_id
    ? resolveSpanNode(currentSpan.node_id)
    : undefined;

  const traceEdges = new Set<string>();
  for (const sp of sortedSpans) {
    const dst = spanEntityById.get(sp.span_id);
    const src = sp.parent_id ? spanEntityById.get(sp.parent_id) : undefined;
    if (src && dst && src !== dst) {
      traceEdges.add(`${src}->${dst}`);
    }
  }

  for (const n of nodes) {
    const inTrace = traceNodeIds.has(n.id);
    n.isCurrentStep = n.id === currentEntityId;
    n.highlighted = inTrace;
    n.dimmed = !inTrace;
  }

  for (const e of edges) {
    const inTrace = traceEdges.has(`${e.source}->${e.target}`);
    e.highlighted = inTrace;
    e.dimmed = !inTrace;
  }
}

function appendRuntimeDriftEdges(
  edgeMap: Map<string, ViewEdgeData>,
  visibleNodeIds: Set<string>,
  runtime: RuntimeOverlayData | null,
  layers: LayerFilter,
  resolveEndpoint?: FlowStepResolver,
): void {
  if (!runtime || !layers.runtime) return;
  for (const [key, metric] of Object.entries(runtime.edge_metrics ?? {})) {
    if (metric.static) continue;
    const arrowIdx = key.indexOf("->");
    if (arrowIdx <= 0) continue;
    const rawSource = key.slice(0, arrowIdx);
    const rawTarget = key.slice(arrowIdx + 2);
    const source = resolveEndpoint ? resolveEndpoint(rawSource) : rawSource;
    const target = resolveEndpoint ? resolveEndpoint(rawTarget) : rawTarget;
    if (!source || !target || source === target) continue;
    if (!visibleNodeIds.has(source) || !visibleNodeIds.has(target)) continue;
    const baseId = `${source}->${target}`;
    const edgeId = edgeMap.has(baseId) ? `${baseId}#runtime` : baseId;
    mergeEdgeIntoMap(edgeMap, {
      id: edgeId,
      source,
      target,
      kinds: ["runtime"],
      label: `runtime (${metric.span_count})`,
      count: metric.span_count,
      confidence: "runtime",
      runtimeOnly: true,
    });
  }
}

function attachProjectedMetrics(
  nodes: ViewNodeData[],
  runtime: RuntimeOverlayData | null,
  overview: OverviewData,
  chunks: Record<string, PartChunk>,
): void {
  if (!runtime) return;
  for (const n of nodes) {
    if (!n.metrics) {
      n.metrics = projectRuntimeNodeMetrics(n.id, runtime, overview, chunks);
    }
  }
}

function pluralCount(count: number, singular: string): string {
  return `${count} ${count === 1 ? singular : `${singular}s`}`;
}

export function buildOverviewGraph(opts: ViewBuildOptions): ViewGraphInput {
  const {
    overview,
    chunks,
    layers,
    exactOnly,
    runtime,
    dataflow,
    activeFlow,
    flowStepIndex,
    activeTrace,
    traceSpanIndex,
  } = opts;

  const nodes: ViewNodeData[] = [];
  const nodeIds = new Set<string>();

  for (const part of overview.parts) {
    nodes.push({
      id: part.id,
      label: part.name,
      subtitle: `${part.kind} · ${pluralCount(part.counts.files, "file")}`,
      kind: part.kind,
      badge: part.kind,
      changeStatus: getPartChangeStatus(part.id, overview),
      drillable: true,
      partId: part.id,
      evidence: part.evidence,
      metrics: projectRuntimeNodeMetrics(part.id, runtime, overview, chunks),
    });
    nodeIds.add(part.id);
  }

  // Filter overview edges by active layers first, projecting mod:* endpoints to part_id
  const groupToPart = new Map(overview.groups.map((g) => [g.id, g.part_id]));
  const chunkNodeToPart = new Map<string, string>();
  for (const [pid, chunk] of Object.entries(chunks)) {
    for (const cn of chunk.nodes) {
      chunkNodeToPart.set(cn.id, groupToPart.get(cn.module_id) ?? pid);
    }
  }
  const visibleEdges: ViewEdgeData[] = [];
  const connectedBoundaryIds = new Set<string>();
  const edgeMap = new Map<string, ViewEdgeData>();

  for (const oe of overview.edges as OverviewEdge[]) {
    if (!passesConfidenceFilter(oe.confidence, exactOnly)) continue;
    const src = groupToPart.get(oe.source) ?? oe.source;
    const tgt = groupToPart.get(oe.target) ?? oe.target;
    if (src === tgt) continue;
    const { kinds, kindCounts, count } = filterKindsByLayers(oe.kinds, layers);
    if (kinds.length === 0 || count <= 0) continue;
    const edge: ViewEdgeData = {
      id: `${src}->${tgt}`,
      source: src,
      target: tgt,
      kinds,
      kindCounts,
      label: count > 1 ? `${kinds.join(", ")} (${count})` : kinds.join(", "),
      count,
      confidence: oe.confidence,
      evidence: oe.evidence_sample,
    };
    mergeEdgeIntoMap(edgeMap, edge);
    connectedBoundaryIds.add(src);
    connectedBoundaryIds.add(tgt);
  }

  if (dataflow && layers.data) {
    for (const df of dataflow.edges) {
      if (!passesConfidenceFilter(df.confidence, exactOnly)) continue;
      if (!overview.boundaries.some((b) => b.id === df.sink_boundary_id)) continue;
      const loc = resolveDataflowSourceLocation(df, overview, opts.chunks);
      const srcId = nodeIds.has(df.entry_id)
        ? df.entry_id
        : loc.partId && nodeIds.has(loc.partId)
          ? loc.partId
          : undefined;
      if (!srcId) continue;
      mergeEdgeIntoMap(edgeMap, {
        id: `${srcId}->${df.sink_boundary_id}`,
        source: srcId,
        target: df.sink_boundary_id,
        kinds: ["dataflow"],
        label: formatDataflowEdgeLabel(df),
        count: 1,
        confidence: df.confidence,
        evidence: df.evidence,
        isDataflow: true,
      });
      connectedBoundaryIds.add(df.sink_boundary_id);
    }
  }

  for (const b of overview.boundaries) {
    if (!passesConfidenceFilter(b.confidence, exactOnly)) continue;
    if (!isBoundaryVisibleInLayers(b, layers) && !connectedBoundaryIds.has(b.id)) continue;
    nodes.push({
      id: b.id,
      label: b.label,
      subtitle: `${b.boundary} (${b.kind})`,
      kind: b.boundary,
      badge: b.kind,
      confidence: b.confidence,
      drillable: false,
      evidence: b.evidence,
      metrics: runtime?.node_metrics?.[b.id] ?? null,
    });
    nodeIds.add(b.id);
  }

  const resolveOverviewEndpoint: FlowStepResolver = (rawId) => {
    if (nodeIds.has(rawId)) return rawId;
    const fromGroup = groupToPart.get(rawId);
    if (fromGroup && nodeIds.has(fromGroup)) return fromGroup;
    const fromChunk = chunkNodeToPart.get(rawId);
    if (fromChunk && nodeIds.has(fromChunk)) return fromChunk;
    const fromRuntime = runtime?.node_to_part?.[rawId];
    if (fromRuntime && nodeIds.has(fromRuntime)) return fromRuntime;
    return undefined;
  };

  appendRuntimeDriftEdges(edgeMap, nodeIds, runtime, layers, resolveOverviewEndpoint);

  for (const e of edgeMap.values()) {
    if (nodeIds.has(e.source) && nodeIds.has(e.target)) {
      visibleEdges.push(e);
    }
  }

  const flowPartId = overview.flow_index.find((flow) => flow.id === activeFlow?.id)?.part_id;
  applyDescriptionsToNodes(nodes, opts.descriptions);
  applyFlowDimming(nodes, visibleEdges, activeFlow, flowStepIndex, (nodeId) =>
    nodeIds.has(nodeId) ? nodeId : flowPartId,
  );
  if (!activeFlow) {
    applyTraceDimming(nodes, visibleEdges, activeTrace, traceSpanIndex, resolveOverviewEndpoint);
  }
  const capped = capNodesForView(nodes, visibleEdges, "overview");
  return { nodes: capped.nodes, edges: capped.edges, foldedCount: capped.foldedCount };
}

export function buildPartGraph(
  partId: string,
  opts: ViewBuildOptions,
): ViewGraphInput {
  const {
    overview,
    chunks,
    layers,
    exactOnly,
    runtime,
    activeFlow,
    flowStepIndex,
    activeTrace,
    traceSpanIndex,
  } = opts;
  const partGroups = overview.groups.filter((g) => g.part_id === partId);
  const insideGroupIds = new Set(partGroups.map((g) => g.id));

  const nodes: ViewNodeData[] = [];
  const nodeIds = new Set<string>();
  const boundaryMap = new Map(overview.boundaries.map((b) => [b.id, b]));
  const partMap = new Map(overview.parts.map((p) => [p.id, p]));
  const groupMap = new Map(overview.groups.map((g) => [g.id, g]));
  const stepNodeModules = new Map<string, string>();
  for (const chunkNode of chunks[partId]?.nodes ?? []) {
    stepNodeModules.set(chunkNode.id, chunkNode.module_id);
  }

  // Inside band (partition 1)
  for (const grp of partGroups) {
    nodes.push({
      id: grp.id,
      label: grp.name,
      subtitle: `${grp.language} · ${pluralCount(grp.counts.files ?? 0, "file")}`,
      kind: "group",
      badge: grp.tier,
      tier: grp.tier,
      changeStatus: getGroupChangeStatus(grp.id, overview),
      drillable: true,
      partition: 1,
      partId,
      groupId: grp.id,
      metrics: runtime?.node_metrics?.[grp.id] ?? null,
    });
    nodeIds.add(grp.id);
  }

  // Map any node/group id to its representative inside/outside entity in Part view
  const resolveEntity = (id: string): string | null => {
    if (insideGroupIds.has(id)) return id;
    if (id === partId) return partGroups[0]?.id ?? partId;
    if (groupMap.has(id)) {
      const g = groupMap.get(id)!;
      return g.part_id === partId ? g.id : g.part_id;
    }
    if (partMap.has(id) || boundaryMap.has(id)) return id;
    return null;
  };

  const ensureExternalNode = (id: string, partition: 0 | 2) => {
    if (nodeIds.has(id)) return;
    const extPart = partMap.get(id);
    if (extPart) {
      nodes.push({
        id: extPart.id,
        label: extPart.name,
        subtitle: `part:${extPart.kind}`,
        kind: extPart.kind,
        badge: partition === 0 ? "used by" : "uses",
        changeStatus: getPartChangeStatus(extPart.id, overview),
        drillable: true,
        partition,
        partId: extPart.id,
        evidence: extPart.evidence,
      });
      nodeIds.add(id);
      return;
    }
    const b = boundaryMap.get(id);
    if (b && passesConfidenceFilter(b.confidence, exactOnly)) {
      nodes.push({
        id: b.id,
        label: b.label,
        subtitle: `${b.boundary} (${b.kind})`,
        kind: b.boundary,
        badge: b.kind,
        confidence: b.confidence,
        drillable: false,
        partition,
        evidence: b.evidence,
      });
      nodeIds.add(id);
    }
  };

  const edgeMap = new Map<string, ViewEdgeData>();
  for (const oe of overview.edges) {
    if (!passesConfidenceFilter(oe.confidence, exactOnly)) continue;
    const { kinds, kindCounts, count } = filterKindsByLayers(oe.kinds, layers);
    if (kinds.length === 0 || count <= 0) continue;

    const src = resolveEntity(oe.source);
    const tgt = resolveEntity(oe.target);
    if (!src || !tgt || src === tgt) continue;

    const srcInside = insideGroupIds.has(src) || src === partId;
    const tgtInside = insideGroupIds.has(tgt) || tgt === partId;
    if (!srcInside && !tgtInside) continue;

    if (!srcInside && tgtInside) ensureExternalNode(src, 0); // Used by
    if (srcInside && !tgtInside) ensureExternalNode(tgt, 2); // Uses

    if (nodeIds.has(src) && nodeIds.has(tgt)) {
      mergeEdgeIntoMap(edgeMap, {
        id: `${src}->${tgt}`,
        source: src,
        target: tgt,
        kinds,
        kindCounts,
        count,
        confidence: oe.confidence,
        evidence: oe.evidence_sample,
        label: count > 1 ? `${kinds.join(", ")} (${count})` : kinds.join(", "),
      });
    }
  }

  // Project dataflow overlay edges onto Part view groups -> boundaries
  if (opts.dataflow && layers.data) {
    for (const df of opts.dataflow.edges) {
      if (!passesConfidenceFilter(df.confidence, exactOnly)) continue;
      const loc = resolveDataflowSourceLocation(df, overview, chunks);
      const srcGroup =
        loc.groupId && insideGroupIds.has(loc.groupId)
          ? loc.groupId
          : loc.partId === partId
            ? partGroups[0]?.id
            : undefined;
      if (!srcGroup || !boundaryMap.has(df.sink_boundary_id)) continue;
      ensureExternalNode(df.sink_boundary_id, 2);
      if (nodeIds.has(srcGroup) && nodeIds.has(df.sink_boundary_id)) {
        mergeEdgeIntoMap(edgeMap, {
          id: `${srcGroup}->${df.sink_boundary_id}`,
          source: srcGroup,
          target: df.sink_boundary_id,
          kinds: ["dataflow"],
          label: formatDataflowEdgeLabel(df),
          count: 1,
          confidence: df.confidence,
          evidence: df.evidence,
          isDataflow: true,
        });
      }
    }
  }

  // Fallback if part had no groups (e.g. an empty/virtual part)
  if (partGroups.length === 0) {
    const part = partMap.get(partId);
    if (part) {
      nodes.push({
        id: part.id,
        label: part.name,
        subtitle: part.kind,
        kind: part.kind,
        partition: 1,
        partId: part.id,
        evidence: part.evidence,
      });
      nodeIds.add(part.id);
    }
  }

  const resolvePartTraceNode: FlowStepResolver = (nodeId) => {
    const moduleId = stepNodeModules.get(nodeId);
    const entityId = resolveEntity(moduleId ?? nodeId);
    return entityId !== null && nodeIds.has(entityId) ? entityId : undefined;
  };
  appendRuntimeDriftEdges(edgeMap, nodeIds, runtime, layers, resolvePartTraceNode);
  attachProjectedMetrics(nodes, runtime, overview, chunks);

  const edges = Array.from(edgeMap.values());
  applyDescriptionsToNodes(nodes, opts.descriptions);
  applyFlowDimming(nodes, edges, activeFlow, flowStepIndex, resolvePartTraceNode);
  if (!activeFlow) {
    applyTraceDimming(nodes, edges, activeTrace, traceSpanIndex, resolvePartTraceNode);
  }
  const capped = capNodesForView(nodes, edges, `part:${partId}`);
  return { nodes: capped.nodes, edges: capped.edges, foldedCount: capped.foldedCount };
}

function directoryOf(filePath: string): string {
  const idx = filePath.lastIndexOf("/");
  return idx >= 0 ? filePath.slice(0, idx) : ".";
}

export function buildGroupGraph(
  partId: string,
  groupId: string,
  dirFilter: string | null,
  opts: ViewBuildOptions,
): ViewGraphInput {
  const {
    overview,
    chunks,
    layers,
    exactOnly,
    runtime,
    activeFlow,
    flowStepIndex,
    activeTrace,
    traceSpanIndex,
  } = opts;
  const chunk = chunks[partId];
  if (!chunk) {
    return { nodes: [], edges: [], foldedCount: 0 };
  }

  let files = chunk.files.filter((f) => f.module_id === groupId);
  if (dirFilter) {
    files = files.filter((f) => directoryOf(f.path) === dirFilter);
  }

  const useDirChips = !dirFilter && files.length > MAX_GROUP_FILES;
  const nodes: ViewNodeData[] = [];
  const nodeIds = new Set<string>();
  const fileToEntity = new Map<string, string>();

  if (useDirChips) {
    const dirGroups = new Map<string, typeof files>();
    for (const f of files) {
      const dir = directoryOf(f.path);
      const list = dirGroups.get(dir) ?? [];
      list.push(f);
      dirGroups.set(dir, list);
    }
    for (const [dir, dirFiles] of Array.from(dirGroups.entries()).sort((a, b) =>
      a[0].localeCompare(b[0]),
    )) {
      const id = `dir:${dir}`;
      const symCount = dirFiles.reduce((acc, f) => acc + f.symbols.length, 0);
      nodes.push({
        id,
        label: dir.split("/").pop() || dir,
        subtitle: `${dir} · ${pluralCount(dirFiles.length, "file")} · ${pluralCount(symCount, "symbol")}`,
        kind: "dir_chip",
        badge: pluralCount(dirFiles.length, "file"),
        drillable: true,
        partId,
        groupId,
        filePath: dir,
        meta: { fullDir: dir },
      });
      nodeIds.add(id);
      for (const f of dirFiles) {
        fileToEntity.set(f.path, id);
      }
    }
  } else {
    for (const f of files) {
      const id = `file:${f.path}`;
      nodes.push({
        id,
        label: f.path.split("/").pop() || f.path,
        subtitle: `${f.symbols.length} symbols · ${f.loc} loc`,
        kind: f.is_infra ? "infra_file" : "file",
        badge: f.tier,
        tier: f.tier,
        changeStatus: getFileChangeStatus(f.path, overview.delta),
        drillable: true,
        partId,
        groupId,
        filePath: f.path,
        evidence: [{ file: f.path, line: 1, source: f.tier }],
      });
      nodeIds.add(id);
      fileToEntity.set(f.path, id);
    }
  }

  const nodeFileLookup = new Map<string, string>();
  for (const n of chunk.nodes) {
    if (n.file && fileToEntity.has(n.file)) {
      nodeFileLookup.set(n.id, fileToEntity.get(n.file)!);
    }
  }

  const boundaryMap = new Map(overview.boundaries.map((b) => [b.id, b]));
  const edgeMap = new Map<string, ViewEdgeData>();

  for (const e of chunk.edges as ChunkEdge[]) {
    if (!passesConfidenceFilter(e.confidence, exactOnly)) continue;
    if (!isEdgeVisibleInLayers(e, layers)) continue;
    const srcEntity = nodeFileLookup.get(e.source);
    const tgtEntity = nodeFileLookup.get(e.target) ?? (boundaryMap.has(e.target) ? e.target : undefined);
    if (!srcEntity || !tgtEntity || srcEntity === tgtEntity) continue;

    if (!nodeIds.has(tgtEntity) && boundaryMap.has(tgtEntity)) {
      const b = boundaryMap.get(tgtEntity)!;
      if (!passesConfidenceFilter(b.confidence, exactOnly)) continue;
      nodes.push({
        id: b.id,
        label: b.label,
        subtitle: `${b.boundary} (${b.kind})`,
        kind: b.boundary,
        badge: b.kind,
        confidence: b.confidence,
        drillable: false,
        evidence: b.evidence,
      });
      nodeIds.add(b.id);
    }

    if (nodeIds.has(srcEntity) && nodeIds.has(tgtEntity)) {
      mergeEdgeIntoMap(edgeMap, {
        id: `${srcEntity}->${tgtEntity}`,
        source: srcEntity,
        target: tgtEntity,
        kinds: [e.kind],
        label: e.kind,
        count: 1,
        confidence: e.confidence,
        evidence: e.evidence,
      });
    }
  }

  if (opts.dataflow && layers.data) {
    for (const df of opts.dataflow.edges) {
      if (!passesConfidenceFilter(df.confidence, exactOnly)) continue;
      const firstFile = df.path[0]?.file ?? df.evidence[0]?.file;
      const srcEntity =
        nodeFileLookup.get(df.entry_id) ??
        (firstFile ? fileToEntity.get(firstFile) : undefined);
      if (!srcEntity || !boundaryMap.has(df.sink_boundary_id)) continue;
      if (!nodeIds.has(df.sink_boundary_id)) {
        const b = boundaryMap.get(df.sink_boundary_id)!;
        if (!passesConfidenceFilter(b.confidence, exactOnly)) continue;
        nodes.push({
          id: b.id,
          label: b.label,
          subtitle: `${b.boundary} (${b.kind})`,
          kind: b.boundary,
          badge: b.kind,
          confidence: b.confidence,
          drillable: false,
          evidence: b.evidence,
        });
        nodeIds.add(b.id);
      }
      if (nodeIds.has(srcEntity) && nodeIds.has(df.sink_boundary_id)) {
        mergeEdgeIntoMap(edgeMap, {
          id: `${srcEntity}->${df.sink_boundary_id}`,
          source: srcEntity,
          target: df.sink_boundary_id,
          kinds: ["dataflow"],
          label: formatDataflowEdgeLabel(df),
          count: 1,
          confidence: df.confidence,
          evidence: df.evidence,
          isDataflow: true,
        });
      }
    }
  }

  const resolveGroupNode: FlowStepResolver = (nodeId) =>
    nodeFileLookup.get(nodeId) ?? (nodeIds.has(nodeId) ? nodeId : undefined);
  appendRuntimeDriftEdges(edgeMap, nodeIds, runtime, layers, resolveGroupNode);
  attachProjectedMetrics(nodes, runtime, overview, chunks);

  const edges = Array.from(edgeMap.values());
  applyDescriptionsToNodes(nodes, opts.descriptions);
  applyFlowDimming(nodes, edges, activeFlow, flowStepIndex, resolveGroupNode);
  if (!activeFlow) {
    applyTraceDimming(nodes, edges, activeTrace, traceSpanIndex, resolveGroupNode);
  }
  const capped = capNodesForView(nodes, edges, `group:${groupId}`);
  return { nodes: capped.nodes, edges: capped.edges, foldedCount: capped.foldedCount };
}

export function buildFileGraph(
  partId: string,
  groupId: string,
  filePath: string,
  opts: ViewBuildOptions,
): ViewGraphInput {
  const {
    overview,
    chunks,
    layers,
    exactOnly,
    runtime,
    activeFlow,
    flowStepIndex,
    activeTrace,
    traceSpanIndex,
  } = opts;
  const chunk = chunks[partId];
  if (!chunk) {
    return { nodes: [], edges: [], foldedCount: 0 };
  }

  const fileNodes = chunk.nodes.filter(
    (n) => n.file === filePath && passesConfidenceFilter(n.confidence, exactOnly),
  );
  const fileNodeMap = new Map<string, ChunkNode>(fileNodes.map((n) => [n.id, n]));

  // Include file.symbols rows if any aren't already in chunk.nodes
  const fileRow = chunk.files.find((f) => f.path === filePath);
  if (fileRow) {
    for (const sym of fileRow.symbols) {
      const hasMatch = fileNodes.some((n) => n.symbol === sym.name || n.label === sym.name);
      if (!hasMatch) {
        const synId = `sym:${filePath}:${sym.name}:${sym.line}`;
        const synNode: ChunkNode = {
          id: synId,
          kind: sym.kind,
          label: sym.name,
          module_id: groupId,
          file: filePath,
          line: sym.line,
          symbol: sym.name,
          tier: fileRow.tier,
          confidence: "exact",
          evidence: [{ file: filePath, line: sym.line, source: fileRow.tier }],
        };
        fileNodes.push(synNode);
        fileNodeMap.set(synId, synNode);
      }
    }
  }

  const degree = new Map<string, number>();
  for (const n of fileNodes) degree.set(n.id, 0);

  const relevantEdges = chunk.edges.filter(
    (e) =>
      passesConfidenceFilter(e.confidence, exactOnly) &&
      isEdgeVisibleInLayers(e, layers) &&
      (fileNodeMap.has(e.source) || fileNodeMap.has(e.target)),
  );
  for (const e of relevantEdges) {
    if (degree.has(e.source)) degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    if (degree.has(e.target)) degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
  }

  const sortedFileNodes = [...fileNodes].sort((a, b) => {
    const degDiff = (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0);
    if (degDiff !== 0) return degDiff;
    return a.id.localeCompare(b.id);
  });

  const keptFileNodes = sortedFileNodes.slice(0, MAX_FILE_SYMBOLS);
  const extraFileNodes = sortedFileNodes.slice(MAX_FILE_SYMBOLS);
  const keptIds = new Set(keptFileNodes.map((n) => n.id));

  const nodes: ViewNodeData[] = keptFileNodes.map((n) => ({
    id: n.id,
    label: n.label,
    subtitle: `${n.kind} · L${n.line}`,
    kind: n.kind,
    badge: n.confidence === "heuristic" ? "approx" : n.tier,
    tier: n.tier,
    confidence: n.confidence,
    changeStatus: getFileChangeStatus(n.file, overview.delta),
    drillable: true,
    partId,
    groupId,
    filePath: n.file,
    symbolId: n.id,
    evidence: n.evidence,
  }));

  const nodeIds = new Set(nodes.map((n) => n.id));
  const foldId = `fold:file:${filePath}`;
  if (extraFileNodes.length > 0) {
    nodes.push({
      id: foldId,
      label: `+${extraFileNodes.length} more`,
      subtitle: `${extraFileNodes.length} additional symbols`,
      kind: "fold",
      badge: `+${extraFileNodes.length}`,
      foldCount: extraFileNodes.length,
      foldedIds: extraFileNodes.map((n) => n.id),
      drillable: false,
    });
    nodeIds.add(foldId);
  }

  const boundaryMap = new Map(overview.boundaries.map((b) => [b.id, b]));
  const chunkNodeMap = new Map(chunk.nodes.map((n) => [n.id, n]));
  const edgeMap = new Map<string, ViewEdgeData>();

  const ensureNeighbor = (id: string) => {
    if (nodeIds.has(id)) return;
    const cn = chunkNodeMap.get(id);
    if (cn && passesConfidenceFilter(cn.confidence, exactOnly)) {
      nodes.push({
        id: cn.id,
        label: cn.label,
        subtitle: `${cn.file}:${cn.line}`,
        kind: cn.kind,
        badge: cn.tier,
        tier: cn.tier,
        confidence: cn.confidence,
        drillable: true,
        partId,
        groupId: cn.module_id,
        filePath: cn.file,
        symbolId: cn.id,
        evidence: cn.evidence,
      });
      nodeIds.add(cn.id);
      return;
    }
    const b = boundaryMap.get(id);
    if (b && passesConfidenceFilter(b.confidence, exactOnly)) {
      nodes.push({
        id: b.id,
        label: b.label,
        subtitle: `${b.boundary} (${b.kind})`,
        kind: b.boundary,
        badge: b.kind,
        confidence: b.confidence,
        drillable: false,
        evidence: b.evidence,
      });
      nodeIds.add(b.id);
    }
  };

  for (const e of relevantEdges) {
    const src = fileNodeMap.has(e.source) ? (keptIds.has(e.source) ? e.source : foldId) : e.source;
    const tgt = fileNodeMap.has(e.target) ? (keptIds.has(e.target) ? e.target : foldId) : e.target;
    if (src === tgt) continue;
    ensureNeighbor(src);
    ensureNeighbor(tgt);
    if (nodeIds.has(src) && nodeIds.has(tgt)) {
      mergeEdgeIntoMap(edgeMap, {
        id: `${src}->${tgt}`,
        source: src,
        target: tgt,
        kinds: [e.kind],
        label: e.kind,
        count: 1,
        confidence: e.confidence,
        evidence: e.evidence,
      });
    }
  }

  if (opts.dataflow && layers.data) {
    for (const df of opts.dataflow.edges) {
      if (!passesConfidenceFilter(df.confidence, exactOnly)) continue;
      const candSrc = fileNodeMap.has(df.entry_id)
        ? df.entry_id
        : fileNodeMap.has(`sym:${df.source_fqname}`)
          ? `sym:${df.source_fqname}`
          : fileNodeMap.has(df.source_fqname)
            ? df.source_fqname
            : undefined;
      if (!candSrc) continue;
      const src = keptIds.has(candSrc) ? candSrc : foldId;
      ensureNeighbor(df.sink_boundary_id);
      if (nodeIds.has(src) && nodeIds.has(df.sink_boundary_id)) {
        mergeEdgeIntoMap(edgeMap, {
          id: `${src}->${df.sink_boundary_id}`,
          source: src,
          target: df.sink_boundary_id,
          kinds: ["dataflow"],
          label: formatDataflowEdgeLabel(df),
          count: 1,
          confidence: df.confidence,
          evidence: df.evidence,
          isDataflow: true,
        });
      }
    }
  }

  const resolveFileNode: FlowStepResolver = (nodeId) => {
    if (fileNodeMap.has(nodeId)) return keptIds.has(nodeId) ? nodeId : foldId;
    return nodeIds.has(nodeId) ? nodeId : undefined;
  };
  appendRuntimeDriftEdges(edgeMap, nodeIds, runtime, layers, resolveFileNode);
  attachProjectedMetrics(nodes, runtime, overview, chunks);

  const edges = Array.from(edgeMap.values());
  applyDescriptionsToNodes(nodes, opts.descriptions);
  applyFlowDimming(nodes, edges, activeFlow, flowStepIndex, resolveFileNode);
  if (!activeFlow) {
    applyTraceDimming(nodes, edges, activeTrace, traceSpanIndex, resolveFileNode);
  }
  const capped = capNodesForView(nodes, edges, `file:${filePath}`);
  return {
    nodes: capped.nodes,
    edges: capped.edges,
    foldedCount: extraFileNodes.length + capped.foldedCount,
  };
}

export function buildSymbolGraph(
  partId: string,
  symbolId: string,
  opts: ViewBuildOptions,
): ViewGraphInput {
  const {
    overview,
    chunks,
    layers,
    exactOnly,
    runtime,
    activeFlow,
    flowStepIndex,
    activeTrace,
    traceSpanIndex,
  } = opts;
  const chunk = chunks[partId];
  if (!chunk) {
    return { nodes: [], edges: [], foldedCount: 0 };
  }

  const chunkNodeMap = new Map(chunk.nodes.map((n) => [n.id, n]));
  const boundaryMap = new Map(overview.boundaries.map((b) => [b.id, b]));
  const filteredEdges = chunk.edges.filter(
    (e) => passesConfidenceFilter(e.confidence, exactOnly) && isEdgeVisibleInLayers(e, layers),
  );

  // Depth-3 outgoing BFS from symbolId + 1-hop incoming callers
  const includedIds = new Set<string>([symbolId]);
  const outgoing = new Map<string, ChunkEdge[]>();
  const incoming = new Map<string, ChunkEdge[]>();

  for (const e of filteredEdges) {
    const out = outgoing.get(e.source) ?? [];
    out.push(e);
    outgoing.set(e.source, out);
    const inc = incoming.get(e.target) ?? [];
    inc.push(e);
    incoming.set(e.target, inc);
  }

  // Incoming callers (1 hop)
  for (const e of incoming.get(symbolId) ?? []) {
    includedIds.add(e.source);
  }

  // Outgoing call tree up to depth 3
  const queue: Array<{ id: string; depth: number }> = [{ id: symbolId, depth: 0 }];
  const visitedDepth = new Map<string, number>([[symbolId, 0]]);
  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur.depth >= 3) continue;
    const nextEdges = (outgoing.get(cur.id) ?? []).sort((a, b) =>
      a.target.localeCompare(b.target),
    );
    for (const e of nextEdges) {
      includedIds.add(e.target);
      const prevDepth = visitedDepth.get(e.target);
      if (prevDepth === undefined || cur.depth + 1 < prevDepth) {
        visitedDepth.set(e.target, cur.depth + 1);
        queue.push({ id: e.target, depth: cur.depth + 1 });
      }
    }
  }

  // Also include runtime-drift neighbors of symbolId when runtime layer is active
  if (runtime && layers.runtime) {
    for (const [key, metric] of Object.entries(runtime.edge_metrics ?? {})) {
      if (metric.static) continue;
      const arrowIdx = key.indexOf("->");
      if (arrowIdx <= 0) continue;
      const s = key.slice(0, arrowIdx);
      const t = key.slice(arrowIdx + 2);
      if (s === symbolId) includedIds.add(t);
      if (t === symbolId) includedIds.add(s);
    }
  }
  const nodes: ViewNodeData[] = [];
  const nodeIds = new Set<string>();

  // Folded items (and other file-view symbols) are not graph nodes in the chunk, so a
  // jump to them must still render the symbol card from the owning file row.
  if (!chunkNodeMap.has(symbolId) && symbolId.startsWith("sym:")) {
    const [filePath, name, lineText] = parseFileSymbolId(symbolId);
    const line = Number(lineText);
    const fileRow = chunk.files.find((f) => f.path === filePath);
    const symRow = fileRow?.symbols.find(
      (s) => s.name === name && (Number.isFinite(line) ? s.line === line : true),
    );
    if (fileRow && symRow) {
      nodes.push({
        id: symbolId,
        label: symRow.name,
        subtitle: `${fileRow.path}:${symRow.line}`,
        kind: symRow.kind,
        badge: "root",
        tier: fileRow.tier,
        confidence: fileRow.tier === "scip" ? "exact" : "heuristic",
        highlighted: true,
        drillable: false,
        partId,
        groupId: fileRow.module_id,
        filePath: fileRow.path,
        symbolId,
        evidence: [
          {
            file: fileRow.path,
            line: symRow.line,
            source: fileRow.tier === "scip" ? "scip" : "tree-sitter",
          },
        ],
      });
      nodeIds.add(symbolId);
    }
  }

  for (const id of Array.from(includedIds).sort()) {
    const cn = chunkNodeMap.get(id);
    if (cn) {
      nodes.push({
        id: cn.id,
        label: cn.label,
        subtitle: `${cn.file}:${cn.line}`,
        kind: cn.kind,
        badge: cn.id === symbolId ? "root" : cn.tier,
        tier: cn.tier,
        confidence: cn.confidence,
        highlighted: cn.id === symbolId,
        drillable: cn.id !== symbolId,
        partId,
        groupId: cn.module_id,
        filePath: cn.file,
        symbolId: cn.id,
        evidence: cn.evidence,
      });
      nodeIds.add(cn.id);
      continue;
    }
    const b = boundaryMap.get(id);
    if (b) {
      nodes.push({
        id: b.id,
        label: b.label,
        subtitle: `${b.boundary} (${b.kind})`,
        kind: b.boundary,
        badge: b.kind,
        confidence: b.confidence,
        drillable: false,
        evidence: b.evidence,
      });
      nodeIds.add(b.id);
    }
  }

  const edgeMap = new Map<string, ViewEdgeData>();
  for (const e of filteredEdges) {
    if (nodeIds.has(e.source) && nodeIds.has(e.target)) {
      mergeEdgeIntoMap(edgeMap, {
        id: `${e.source}->${e.target}`,
        source: e.source,
        target: e.target,
        kinds: [e.kind],
        label: e.kind,
        count: 1,
        confidence: e.confidence,
        evidence: e.evidence,
      });
    }
  }

  if (opts.dataflow && layers.data) {
    for (const df of opts.dataflow.edges) {
      if (!passesConfidenceFilter(df.confidence, exactOnly)) continue;
      const srcId = nodeIds.has(df.entry_id)
        ? df.entry_id
        : nodeIds.has(`sym:${df.source_fqname}`)
          ? `sym:${df.source_fqname}`
          : nodeIds.has(df.source_fqname)
            ? df.source_fqname
            : undefined;
      if (!srcId) continue;
      if (!nodeIds.has(df.sink_boundary_id)) {
        const b = boundaryMap.get(df.sink_boundary_id);
        if (!b || !passesConfidenceFilter(b.confidence, exactOnly)) continue;
        nodes.push({
          id: b.id,
          label: b.label,
          subtitle: `${b.boundary} (${b.kind})`,
          kind: b.boundary,
          badge: b.kind,
          confidence: b.confidence,
          drillable: false,
          evidence: b.evidence,
        });
        nodeIds.add(b.id);
      }
      if (nodeIds.has(df.sink_boundary_id)) {
        mergeEdgeIntoMap(edgeMap, {
          id: `${srcId}->${df.sink_boundary_id}`,
          source: srcId,
          target: df.sink_boundary_id,
          kinds: ["dataflow"],
          label: formatDataflowEdgeLabel(df),
          count: 1,
          confidence: df.confidence,
          evidence: df.evidence,
          isDataflow: true,
        });
      }
    }
  }

  const resolveSymbolNode: FlowStepResolver = (nodeId) =>
    nodeIds.has(nodeId) ? nodeId : undefined;
  appendRuntimeDriftEdges(edgeMap, nodeIds, runtime, layers, resolveSymbolNode);
  attachProjectedMetrics(nodes, runtime, overview, chunks);

  const edges = Array.from(edgeMap.values());
  applyDescriptionsToNodes(nodes, opts.descriptions);
  applyFlowDimming(nodes, edges, activeFlow, flowStepIndex, resolveSymbolNode);
  if (!activeFlow) {
    applyTraceDimming(nodes, edges, activeTrace, traceSpanIndex, resolveSymbolNode);
  }
  const capped = capNodesForView(nodes, edges, `symbol:${symbolId}`);
  return { nodes: capped.nodes, edges: capped.edges, foldedCount: capped.foldedCount };
}
