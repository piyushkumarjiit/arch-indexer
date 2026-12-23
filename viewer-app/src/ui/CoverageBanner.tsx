import { useState } from "react";
import type { CoverageDiagnostic, OverviewGroup, OverviewPart } from "../types/bundle";

const MAX_VISIBLE = 20;
const REASON_LABELS: Record<string, string> = {
  unsupported_framework: "Unsupported framework",
  low_route_coverage: "Low route coverage",
  framework_detected_no_routes: "No routes detected",
  file_scan_skipped: "Skipped file",
};

function formatBytes(bytes?: number): string | null {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return null;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function resolveTargetId(diag: CoverageDiagnostic, navigableIds: Set<string>): string | null {
  const unitId = typeof diag.unit_id === "string" ? diag.unit_id : "";
  if (unitId && navigableIds.has(unitId)) return unitId;
  const filePath = typeof diag.file === "string" ? diag.file : "";
  if (filePath) return `file:${filePath}`;
  return null;
}

export function CoverageBanner({
  diagnostics,
  parts,
  groups,
  onSelectUnit,
}: {
  diagnostics?: CoverageDiagnostic[];
  parts?: OverviewPart[];
  groups?: OverviewGroup[];
  onSelectUnit?: (unitId: string) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const [collapsed, setCollapsed] = useState(false);

  const items = Array.isArray(diagnostics)
    ? diagnostics.filter(
        (d): d is CoverageDiagnostic =>
          typeof d === "object" && d !== null && !Array.isArray(d),
      )
    : [];
  if (items.length === 0) return null;

  const navigableIds = new Set<string>();
  if (Array.isArray(parts)) {
    for (const p of parts) {
      if (p && typeof p.id === "string" && p.id) navigableIds.add(p.id);
    }
  }
  if (Array.isArray(groups)) {
    for (const g of groups) {
      if (g && typeof g.id === "string" && g.id) navigableIds.add(g.id);
    }
  }

  let unsupported = 0;
  let skipped = 0;
  let other = 0;
  for (const d of items) {
    const r = typeof d.reason === "string" ? d.reason : "";
    if (r === "unsupported_framework") unsupported += 1;
    else if (r === "file_scan_skipped") skipped += 1;
    else other += 1;
  }
  const summaryParts: string[] = [];
  if (unsupported > 0) summaryParts.push(`${unsupported} unsupported ${unsupported === 1 ? "framework" : "frameworks"}`);
  if (skipped > 0) summaryParts.push(`${skipped} skipped ${skipped === 1 ? "file" : "files"}`);
  if (other > 0) summaryParts.push(`${other} coverage ${other === 1 ? "warning" : "warnings"}`);
  const summaryLabel = `Coverage: ${summaryParts.join(" · ")}`;

  if (collapsed) {
    return (
      <div className="arch-coverage-collapsed" role="status" data-testid="coverage-banner">
        <button type="button" className="arch-coverage-pill" data-testid="coverage-pill" onClick={() => setCollapsed(false)} title={summaryLabel}>
          <span className="arch-coverage-icon" aria-hidden="true">!</span>
          <span>{items.length} Coverage</span>
        </button>
      </div>
    );
  }

  const visible = items.slice(0, MAX_VISIBLE);
  const remaining = Math.max(0, items.length - visible.length);

  return (
    <div className="arch-coverage-banner" role="status" data-testid="coverage-banner">
      <div className="arch-coverage-main">
        <span className="arch-coverage-icon" aria-hidden="true">!</span>
        <span className="arch-coverage-summary" data-testid="coverage-summary">{summaryLabel}</span>
        <button type="button" className="arch-coverage-link-btn" data-testid="coverage-toggle-btn" onClick={() => setExpanded((v) => !v)}>
          {expanded ? "Hide details" : "Show details"}
        </button>
        <button type="button" className="arch-mini-btn arch-coverage-collapse-btn" data-testid="coverage-collapse-btn" onClick={() => setCollapsed(true)} title="Collapse to persistent coverage indicator pill">
          Collapse
        </button>
      </div>
      {expanded && (
        <div className="arch-coverage-list" data-testid="coverage-details">
          {visible.map((diag, idx) => {
            const reason = typeof diag.reason === "string" && diag.reason ? diag.reason : "unknown";
            const reasonLabel = REASON_LABELS[reason] ?? reason.replace(/_/g, " ");
            const framework = typeof diag.framework === "string" && diag.framework ? diag.framework : null;
            const filePath = typeof diag.file === "string" && diag.file ? diag.file : null;
            const phase = typeof diag.phase === "string" && diag.phase ? diag.phase : null;
            const evidence =
              diag.manifest_evidence &&
              typeof diag.manifest_evidence === "object" &&
              typeof diag.manifest_evidence.file === "string" &&
              diag.manifest_evidence.file
                ? `${diag.manifest_evidence.file}${typeof diag.manifest_evidence.line === "number" ? `:${diag.manifest_evidence.line}` : ""}`
                : null;
            const unitLabel =
              typeof diag.unit_id === "string" && diag.unit_id
                ? diag.unit_id
                : filePath ?? "";
            const targetId = resolveTargetId(diag, navigableIds);
            const sizeText = formatBytes(diag.size_bytes);
            const limitText = formatBytes(diag.limit_bytes);
            return (
              <div key={`${unitLabel}:${reason}:${framework ?? ""}:${filePath ?? ""}:${idx}`} className="arch-coverage-item" data-testid="coverage-item">
                <span className="arch-coverage-reason">{reasonLabel}</span>
                {framework && <span className="arch-coverage-fw">{framework}</span>}
                {filePath && <span className="arch-coverage-file">{filePath}</span>}
                {sizeText && <span className="arch-coverage-meta">{limitText ? `${sizeText} > ${limitText}` : sizeText}</span>}
                {phase && <span className="arch-coverage-meta">phase: {phase}</span>}
                {evidence && <span className="arch-coverage-meta">{evidence}</span>}
                {unitLabel && (targetId && onSelectUnit ? (
                  <button type="button" className="arch-coverage-unit-btn" onClick={() => onSelectUnit(targetId)} title={`Focus ${targetId}`}>
                    {unitLabel}
                  </button>
                ) : (
                  <span className="arch-coverage-unit-label">{unitLabel}</span>
                ))}
              </div>
            );
          })}
          {remaining > 0 && <span className="arch-coverage-more" data-testid="coverage-more">+{remaining} more</span>}
        </div>
      )}
    </div>
  );
}
