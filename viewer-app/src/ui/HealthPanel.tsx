import { useState } from "react";
import type { OverviewHealth } from "../types/bundle";

export type HealthCategoryKey =
  | "unprotected_mutating_routes"
  | "dead_fe_routes"
  | "unwired_handlers"
  | "potential_secrets"
  | "sccs";

export interface HealthFinding {
  key: string;
  label: string;
  detail: string;
  nodeId: string;
  fixPrompt: string;
}

export interface HealthGroup {
  key: HealthCategoryKey;
  title: string;
  items: HealthFinding[];
}

export function countHealthFindings(health?: OverviewHealth | null): number {
  if (!health) return 0;
  return (
    (health.unprotected_mutating_routes?.length ?? 0) +
    (health.dead_fe_routes?.length ?? 0) +
    (health.unwired_handlers?.length ?? 0) +
    (health.potential_secrets?.length ?? 0) +
    (health.sccs?.length ?? 0)
  );
}

const VIEWER_NODE_ID_RE = /^(ep|fe|sym|file|mod|part|ds|ext|svc|res):/;

function resolveFindingNodeId(id?: string, file?: string): string {
  if (id && VIEWER_NODE_ID_RE.test(id)) return id;
  return file ? `file:${file}` : "";
}

export function groupHealthFindings(health?: OverviewHealth | null): HealthGroup[] {
  const h = health ?? { unprotected_mutating_routes: [], dead_fe_routes: [], unwired_handlers: [], potential_secrets: [], sccs: [] };
  return [
    {
      key: "unprotected_mutating_routes",
      title: "Unprotected Mutating Routes",
      items: (h.unprotected_mutating_routes ?? []).map((r, i) => ({
        key: `unprot:${r.id || r.file}:${r.line}:${i}`,
        label: `${r.method} ${r.route}`,
        detail: `${r.symbol_fqname} · ${r.file}:${r.line}`,
        nodeId: resolveFindingNodeId(r.id, r.file),
        fixPrompt: `Add auth guard to mutating route ${r.method} ${r.route} (${r.symbol_fqname}) at ${r.file}:${r.line} (${r.protected_siblings} sibling routes are protected).`,
      })),
    },
    {
      key: "dead_fe_routes",
      title: "Dead Frontend Routes",
      items: (h.dead_fe_routes ?? []).map((r, i) => ({
        key: `deadfe:${r.id || r.file}:${r.line}:${i}`,
        label: `${r.method} ${r.route}`,
        detail: `${r.file}:${r.line}`,
        nodeId: resolveFindingNodeId(r.id, r.file),
        fixPrompt: `Verify frontend route ${r.method} ${r.route} at ${r.file}:${r.line} — wire a matching backend endpoint or remove the dead call.`,
      })),
    },
    {
      key: "unwired_handlers",
      title: "Unwired Handlers",
      items: (h.unwired_handlers ?? []).map((r, i) => ({
        key: `unwired:${r.id || r.file}:${r.line}:${i}`,
        label: r.symbol_fqname || `${r.method} ${r.route}`,
        detail: `${r.method} ${r.route} · ${r.file}:${r.line}`,
        nodeId: resolveFindingNodeId(r.id, r.file),
        fixPrompt: `Wire handler ${r.symbol_fqname} (${r.method} ${r.route}) at ${r.file}:${r.line} to a router/entrypoint or remove if unused.`,
      })),
    },
    {
      key: "potential_secrets",
      title: "Potential Secrets",
      items: (h.potential_secrets ?? []).map((s, i) => ({
        key: `secret:${s.file}:${s.line}:${s.kind}:${i}`,
        label: s.kind,
        detail: `${s.file}:${s.line}${s.snippet ? ` · ${s.snippet}` : ""}`,
        nodeId: s.file ? `file:${s.file}` : "",
        fixPrompt: `Remove or externalize potential ${s.kind} secret at ${s.file}:${s.line} into env config or a secret manager.`,
      })),
    },
    {
      key: "sccs",
      title: "Dependency Cycles (SCCs)",
      items: (h.sccs ?? []).map((c, i) => ({
        key: `scc:${c.modules.join(",")}:${i}`,
        label: `${c.size} modules (${c.edge_count} edges)`,
        detail: c.modules.join(" → "),
        nodeId: c.modules[0] ?? "",
        fixPrompt: `Break dependency cycle (${c.size} modules, ${c.edge_count} edges) among ${c.modules.join(" -> ")} by extracting an interface or inverting the dependency.`,
      })),
    },
  ];
}

export function HealthBadge({ count, active, onClick }: { count: number; active: boolean; onClick: () => void }) {
  const pillClass = count > 0 ? "arch-pill arch-health-pill--warn" : "arch-pill arch-health-pill--ok";
  return (
    <button type="button" id="btn-health" data-testid="health-badge" className={active ? "arch-btn arch-btn--active" : "arch-btn"} aria-expanded={active} onClick={onClick} title="Architecture health findings">
      <span>Health</span>
      <span className={pillClass} data-testid="health-badge-count">{count}</span>
    </button>
  );
}

export function HealthPanel({ health, onSelectNode, onClose }: { health?: OverviewHealth | null; onSelectNode: (nodeId: string) => void; onClose: () => void }) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const groups = groupHealthFindings(health);
  const total = countHealthFindings(health);

  const handleCopy = async (key: string, prompt: string) => {
    try {
      await navigator.clipboard?.writeText(prompt);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
    setCopiedKey(key);
  };

  return (
    <div className="arch-health-panel" role="region" aria-label="Architecture health" data-testid="health-drawer">
      <div className="arch-health-header">
        <strong>Architecture Health ({total})</strong>
        <button type="button" className="arch-icon-btn" onClick={onClose} aria-label="Close health panel">&times;</button>
      </div>
      <div className="arch-health-body">
        {groups.map((group) => (
          <section key={group.key} className="arch-health-group" data-testid={`health-group-${group.key}`}>
            <div className="arch-health-group-head">
              <span className="arch-health-group-title">{group.title}</span>
              <span className="arch-health-group-count">{group.items.length}</span>
            </div>
            {group.items.length === 0 ? (
              <div className="arch-health-empty">None</div>
            ) : (
              group.items.map((item) => (
                <div key={item.key} className="arch-health-item">
                  <button type="button" className="arch-health-jump" disabled={!item.nodeId} onClick={() => item.nodeId && onSelectNode(item.nodeId)} title={item.nodeId ? `Jump to ${item.nodeId}` : undefined}>
                    <span className="arch-health-item-label">{item.label}</span>
                    <span className="arch-health-item-detail">{item.detail}</span>
                  </button>
                  <button type="button" className="arch-mini-btn arch-health-copy" data-testid={`copy-fix-${item.key}`} onClick={() => void handleCopy(item.key, item.fixPrompt)} title={item.fixPrompt}>
                    {copiedKey === item.key ? "Copied" : "Copy fix"}
                  </button>
                </div>
              ))
            )}
          </section>
        ))}
      </div>
    </div>
  );
}
