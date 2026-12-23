import type {
  RuntimeErrorFrame,
  RuntimeOverlayData,
  RuntimeTrace,
  RuntimeTraceSpan,
} from "../types/bundle";

export function sortTraceSpans(spans: RuntimeTraceSpan[]): RuntimeTraceSpan[] {
  return [...spans].sort(
    (a, b) => a.start_ns - b.start_ns || a.span_id.localeCompare(b.span_id),
  );
}

export function resolveSpanErrorFrames(
  span: RuntimeTraceSpan,
  runtime?: RuntimeOverlayData | null,
): RuntimeErrorFrame[] {
  if (span.error_frames && span.error_frames.length > 0) {
    return span.error_frames;
  }
  const isErrorSpan = span.status === "ERROR" || Boolean(span.exception_type);
  if (isErrorSpan && span.node_id) {
    return runtime?.node_metrics?.[span.node_id]?.error_frames ?? [];
  }
  return [];
}

export function TraceReplay({
  trace,
  spanIndex,
  runtime,
  onPrev,
  onNext,
  onExit,
  onFocusNode,
  onJumpToFrame,
}: {
  trace: RuntimeTrace | null;
  spanIndex: number;
  runtime?: RuntimeOverlayData | null;
  onPrev: () => void;
  onNext: () => void;
  onExit: () => void;
  onFocusNode?: (nodeId: string) => void;
  onJumpToFrame?: (frame: RuntimeErrorFrame, fallbackNodeId?: string | null) => void;
}) {
  if (!trace || trace.spans.length === 0) return null;

  const sortedSpans = sortTraceSpans(trace.spans);
  const total = sortedSpans.length;
  const clampedIdx = Math.max(0, Math.min(total - 1, spanIndex));
  const span = sortedSpans[clampedIdx];
  const durMs = (span.dur_ns / 1_000_000).toFixed(2);
  const isError = span.status === "ERROR";
  const errorFrames = resolveSpanErrorFrames(span, runtime);

  const handleFrameJump = (frame: RuntimeErrorFrame) => {
    if (onJumpToFrame) {
      onJumpToFrame(frame, span.node_id);
    } else if (span.node_id) {
      onFocusNode?.(span.node_id);
    }
  };

  const handleExceptionClick = () => {
    if (errorFrames.length > 0) {
      handleFrameJump(errorFrames[0]);
    } else if (span.node_id) {
      onFocusNode?.(span.node_id);
    }
  };

  return (
    <div
      className="arch-trace-replay"
      role="region"
      aria-label="Trace replay"
      data-testid="trace-replay-banner"
    >
      <div className="arch-trace-replay__info">
        <span className="arch-badge arch-badge--layer-runtime" data-testid="trace-replay-step">
          span {clampedIdx + 1} of {total}
        </span>
        <span className="arch-trace-replay__name">{span.name}</span>
        {span.node_id && (
          <button
            type="button"
            className="arch-link-btn arch-trace-replay__node"
            data-testid="trace-replay-node"
            onClick={() => onFocusNode?.(span.node_id!)}
          >
            {span.node_id}
          </button>
        )}
        <span className="arch-badge">{durMs} ms</span>
        <span className={`arch-badge ${isError ? "arch-badge--rt-error" : ""}`}>
          {span.status}
        </span>
        <span className="arch-badge arch-badge--layer-runtime" data-testid="trace-replay-tier">
          {span.match_tier}
        </span>
        {span.exception_type &&
          (errorFrames.length > 0 || span.node_id ? (
            <button
              type="button"
              className="arch-badge arch-badge--rt-error arch-trace-replay__exc-btn"
              data-testid="trace-replay-exception"
              title="Jump to exception frame in Inspector"
              onClick={handleExceptionClick}
            >
              {span.exception_type}
            </button>
          ) : (
            <span className="arch-badge arch-badge--rt-error" data-testid="trace-replay-exception">
              {span.exception_type}
            </span>
          ))}
        {errorFrames.length > 0 && (
          <div className="arch-trace-replay__frames" data-testid="trace-replay-frames">
            {errorFrames.map((fr, idx) => (
              <button
                key={`${fr.file}:${fr.line}:${fr.fqname ?? ""}:${idx}`}
                type="button"
                className="arch-link-btn arch-trace-replay__frame"
                data-testid="trace-replay-frame"
                title={fr.fqname ? `${fr.fqname} (${fr.file}:${fr.line})` : `${fr.file}:${fr.line}`}
                onClick={() => handleFrameJump(fr)}
              >
                {fr.fqname ? `${fr.fqname} ` : ""}
                {fr.file}:{fr.line}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="arch-trace-replay__actions">
        <button
          type="button"
          className="arch-btn"
          data-testid="trace-replay-prev"
          onClick={onPrev}
          disabled={clampedIdx === 0}
        >
          &larr; Prev
        </button>
        <button
          type="button"
          className="arch-btn arch-btn--primary"
          data-testid="trace-replay-next"
          onClick={onNext}
          disabled={clampedIdx >= total - 1}
        >
          Next &rarr;
        </button>
        <button
          type="button"
          className="arch-btn"
          data-testid="trace-replay-exit"
          onClick={onExit}
        >
          Exit
        </button>
      </div>
    </div>
  );
}
