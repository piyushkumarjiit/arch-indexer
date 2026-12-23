import { useState } from "react";
import type { CoverageDiagnostic } from "../types/bundle";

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

export function CoverageBanner({
  diagnostics,
  onSelectUnit,
}: {
  diagnostics?: CoverageDiagnostic[];
  onSelectUnit?: (unitId: string) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const [collapsed, setCollapsed] = useState(false);

  if (!diagnostics || diagnostics.length === 0) return null;

  let unsupported = 0;
  let skipped = 0;
  let other = 0;
  for (const d of diagnostics) {
    if (d.reason === "unsupported_framework") unsupported += 1;
    else if (d.reason === "file_scan_skipped") skipped += 1;
    else other += 1;
  }
  const parts: string[] = [];
  if (unsupported > 0) parts.push(`${unsupported} unsupported ${unsupported === 1 ? "framework" : "frameworks"}`);
  if (skipped > 0) parts.push(`${skipped} skipped ${skipped === 1 ? "file" : "files"}`);
  if (other > 0) parts.push(`${other} coverage ${other === 1 ? "warning" : "warnings"}`);
  const summaryLabel = `Coverage: ${parts.join(" · ")}`;

  if (collapsed) {
    return (
      <div className="arch-coverage-collapsed" role="status" data-testid="coverage-banner">
        <button type="button" className="arch-coverage-pill" data-testid="coverage-pill" onClick={() => setCollapsed(false)} title={summaryLabel}>
          <span className="arch-coverage-icon" aria-hidden="true">!</span>
          <span>{diagnostics.length} Coverage</span>
        </button>
      </div>
    );
  }

  const visible = diagnostics.slice(0, MAX_VISIBLE);
  const remaining = Math.max(0, diagnostics.length - visible.length);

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
            const sizeText = formatBytes(diag.size_bytes);
            const limitText = formatBytes(diag.limit_bytes);
            return (
              <div key={`${diag.unit_id}:${diag.reason}:${diag.framework ?? ""}:${diag.file ?? ""}:${idx}`} className="arch-coverage-item" data-testid="coverage-item">
                <span className="arch-coverage-reason">{REASON_LABELS[diag.reason] ?? diag.reason.replace(/_/g, " ")}</span>
                {diag.framework && <span className="arch-coverage-fw">{diag.framework}</span>}
                {diag.file && <span className="arch-coverage-file">{diag.file}</span>}
                {sizeText && <span className="arch-coverage-meta">{limitText ? `${sizeText} > ${limitText}` : sizeText}</span>}
                {diag.phase && <span className="arch-coverage-meta">phase: {diag.phase}</span>}
                {diag.manifest_evidence && <span className="arch-coverage-meta">{`${diag.manifest_evidence.file}:${diag.manifest_evidence.line}`}</span>}
                <button type="button" className="arch-coverage-unit-btn" onClick={() => onSelectUnit?.(diag.unit_id)} title={`Focus ${diag.unit_id}`}>
                  {diag.unit_id}
                </button>
              </div>
            );
          })}
          {remaining > 0 && <span className="arch-coverage-more" data-testid="coverage-more">+{remaining} more</span>}
        </div>
      )}
    </div>
  );
}
