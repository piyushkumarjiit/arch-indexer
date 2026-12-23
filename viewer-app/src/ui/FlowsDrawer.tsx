import { useMemo, useState } from "react";
import type { ChunkNode, DescriptionsData, OverviewData, PartChunk, SearchTuple } from "../types/bundle";

export type AuthFilter = "all" | "auth" | "public" | "unknown";

export interface ExplorerItem {
  key: string;
  flowId: string | null;
  entryId: string;
  partId: string;
  method: string;
  path: string;
  auth: Exclude<AuthFilter, "all">;
  authLabel: string;
  dataStore: string;
  hops: number;
  title: string;
}

const METHOD_RE = /^(?:ep:|route:)?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?:[:\s]+(.*))?$/i;

function parseRoute(raw: string, meta?: Record<string, unknown>, searchRoute?: string) {
  const mMethod = typeof meta?.method === "string" ? meta.method.trim().toUpperCase() : "";
  const mRoute = typeof meta?.route === "string" ? meta.route.trim() : "";
  const src = mRoute || searchRoute || raw;
  const m = METHOD_RE.exec(src);
  const rawMatch = mMethod || m ? null : METHOD_RE.exec(raw);
  return {
    method: mMethod || (m ? m[1].toUpperCase() : "") || (rawMatch ? rawMatch[1].toUpperCase() : ""),
    path: (m ? (m[2] ?? "").trim() : "") || src.replace(/^ep:/, ""),
  };
}

function parseAuth(meta?: Record<string, unknown>): { auth: Exclude<AuthFilter, "all">; authLabel: string } {
  if (!meta) return { auth: "unknown", authLabel: "" };
  if (meta.unprotected === true || meta.auth === false || meta.auth_required === false) {
    return { auth: "public", authLabel: "public" };
  }
  if (typeof meta.auth === "string") {
    const l = meta.auth.trim().toLowerCase();
    return !l || l === "none" || l === "public" || l === "false"
      ? { auth: "public", authLabel: l || "public" }
      : { auth: "auth", authLabel: meta.auth.trim() };
  }
  if (Array.isArray(meta.auth)) {
    const labels = meta.auth.filter((a): a is string => typeof a === "string").map((a) => a.trim()).filter(Boolean);
    if (labels.length > 0) return { auth: "auth", authLabel: labels.join(", ") };
  }
  if (meta.auth === true || meta.auth_required === true) return { auth: "auth", authLabel: "auth" };
  if (Array.isArray(meta.middlewares) && meta.middlewares.some((m) => /auth|jwt|session|guard|login/i.test(String(m)))) {
    return { auth: "auth", authLabel: "middleware" };
  }
  return { auth: "unknown", authLabel: "" };
}

export function buildExplorerItems(
  overview: OverviewData | null,
  chunks: Record<string, PartChunk>,
  searchIndex: SearchTuple[] | null,
  descriptions: DescriptionsData | null,
): ExplorerItem[] {
  if (!overview) return [];
  const nodeById = new Map<string, ChunkNode>();
  for (const chunk of Object.values(chunks)) for (const n of chunk.nodes) nodeById.set(n.id, n);
  const searchById = new Map<string, { label: string; kind: string; partId: string; route?: string }>();
  for (const [id, label, kind, partId, route] of searchIndex ?? []) searchById.set(id, { label, kind, partId, route });

  const items: ExplorerItem[] = [];
  const seen = new Set<string>();
  const makeItem = (
    key: string,
    flowId: string | null,
    entryId: string,
    partId: string,
    dataStore: string,
    hops: number,
    title: string,
    searchRoute?: string,
  ): ExplorerItem => {
    const node = nodeById.get(entryId);
    const { method, path } = parseRoute(entryId, node?.metadata, searchRoute);
    const { auth, authLabel } = parseAuth(node?.metadata);
    return { key, flowId, entryId, partId, method, path, auth, authLabel, dataStore, hops, title };
  };

  for (const fl of overview.flow_index) {
    seen.add(fl.entry_id);
    const s = searchById.get(fl.entry_id);
    const dataStore = fl.ends_at && fl.ends_at !== fl.entry_id ? fl.ends_at : "";
    items.push(makeItem(`flow:${fl.id}`, fl.id, fl.entry_id, fl.part_id, dataStore, fl.step_count, descriptions?.entries?.[fl.id]?.title ?? s?.label ?? "", s?.route));
  }
  for (const [id, s] of searchById.entries()) {
    if (!seen.has(id) && (s.kind === "entrypoint" || s.route)) {
      seen.add(id);
      items.push(makeItem(`route:${id}`, null, id, s.partId, "", 0, s.label || "", s.route));
    }
  }
  for (const [partId, chunk] of Object.entries(chunks)) {
    for (const n of chunk.nodes) {
      if (!seen.has(n.id) && (n.kind === "entrypoint" || n.metadata?.route)) {
        seen.add(n.id);
        items.push(makeItem(`route:${n.id}`, null, n.id, partId, "", 0, n.label || ""));
      }
    }
  }
  return items;
}

export function FlowsDrawer({
  open,
  overview,
  chunks,
  searchIndex,
  descriptions,
  loadingChunks = false,
  chunkError = null,
  onStartFlow,
  onSelectNode,
  onClose,
}: {
  open: boolean;
  overview: OverviewData | null;
  chunks: Record<string, PartChunk>;
  searchIndex: SearchTuple[] | null;
  descriptions: DescriptionsData | null;
  loadingChunks?: boolean;
  chunkError?: string | null;
  onStartFlow: (flowId: string, partId: string) => void;
  onSelectNode: (nodeId: string) => void;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [method, setMethod] = useState("ALL");
  const [auth, setAuth] = useState<AuthFilter>("all");
  const [dataStore, setDataStore] = useState("ALL");
  const [minHops, setMinHops] = useState(0);

  const items = useMemo(() => buildExplorerItems(overview, chunks, searchIndex, descriptions), [overview, chunks, searchIndex, descriptions]);
  const methods = useMemo(() => Array.from(new Set(items.map((i) => i.method).filter(Boolean))).sort(), [items]);
  const dataStores = useMemo(() => Array.from(new Set(items.map((i) => i.dataStore).filter(Boolean))).sort(), [items]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((it) => {
      if (method !== "ALL" && it.method !== method) return false;
      if (auth !== "all" && it.auth !== auth) return false;
      if (dataStore === "__any_ds__" ? !it.dataStore.startsWith("ds:") : dataStore !== "ALL" && it.dataStore !== dataStore) return false;
      if (minHops > 0 && it.hops < minHops) return false;
      if (q && !`${it.method} ${it.path} ${it.entryId} ${it.title} ${it.dataStore} ${it.partId} ${it.authLabel}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [items, query, method, auth, dataStore, minHops]);

  if (!open) return null;

  return (
    <aside className="arch-flows-drawer" role="region" aria-label="Routes and Flows Explorer" data-testid="flows-drawer">
      <div className="arch-flows-drawer-header">
        <strong>Routes &amp; Flows ({filtered.length}/{items.length})</strong>
        <button type="button" className="arch-icon-btn" onClick={onClose} aria-label="Close flows explorer" data-testid="flows-drawer-close">&times;</button>
      </div>
      <div className="arch-flows-drawer-filters">
        <input type="search" className="arch-flows-drawer-search" data-testid="flows-search-input" placeholder="Filter by path, method, store, auth..." value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="arch-flows-drawer-selects">
          <select aria-label="Method" className="arch-flows-drawer-select" data-testid="flows-filter-method" value={method} onChange={(e) => setMethod(e.target.value)}>
            <option value="ALL">Method: All</option>
            {methods.map((m) => <option key={m} value={m}>{m}</option>)}
          </select>
          <select aria-label="Auth" className="arch-flows-drawer-select" data-testid="flows-filter-auth" value={auth} onChange={(e) => setAuth(e.target.value as AuthFilter)}>
            <option value="all">Auth: All</option>
            <option value="auth">Auth: Required</option>
            <option value="public">Auth: Public</option>
            <option value="unknown">Auth: Unknown</option>
          </select>
          <select aria-label="Data store" className="arch-flows-drawer-select" data-testid="flows-filter-datastore" value={dataStore} onChange={(e) => setDataStore(e.target.value)}>
            <option value="ALL">Target: All</option>
            <option value="__any_ds__">Data stores (ds:*)</option>
            {dataStores.map((ds) => <option key={ds} value={ds}>{ds}</option>)}
          </select>
          <select aria-label="Min hops" className="arch-flows-drawer-select" data-testid="flows-filter-hops" value={minHops} onChange={(e) => setMinHops(Number(e.target.value))}>
            <option value={0}>Hops: Any</option>
            <option value={1}>1+ hops</option>
            <option value={2}>2+ hops</option>
            <option value={3}>3+ hops</option>
            <option value={5}>5+ hops</option>
          </select>
        </div>
      </div>
      <div className="arch-flows-drawer-list" data-testid="flows-drawer-list">
        {chunkError && (
          <div className="arch-flows-drawer-empty" role="alert" data-testid="flows-drawer-error">
            Failed to load part details: {chunkError}
          </div>
        )}
        {filtered.length === 0 ? (
          !chunkError && (
            <div className="arch-flows-drawer-empty">
              {loadingChunks ? "Loading part details..." : "No matching routes or flows."}
            </div>
          )
        ) : (
          filtered.map((item) => (
            <button key={item.key} type="button" className="arch-flows-drawer-item" data-testid="flows-drawer-item" onClick={() => (item.flowId ? onStartFlow(item.flowId, item.partId) : onSelectNode(item.entryId))}>
              <div className="arch-flows-drawer-item-top">
                {item.method && <span className="arch-badge arch-badge--method">{item.method}</span>}
                <span className="arch-flows-drawer-path">{item.path}</span>
                {item.hops > 0 && <span className="arch-flows-drawer-hops">{item.hops}h</span>}
              </div>
              <div className="arch-flows-drawer-item-meta">
                {item.dataStore && <span className="arch-flows-drawer-store">{item.dataStore}</span>}
                {item.authLabel && <span className="arch-flows-drawer-auth">{item.authLabel}</span>}
                {!item.flowId && <span className="arch-flows-drawer-auth">route only</span>}
              </div>
            </button>
          ))
        )}
      </div>
    </aside>
  );
}
