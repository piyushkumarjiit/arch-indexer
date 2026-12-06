import type { FlowIndexEntry } from "../types/bundle";

export function flowTargetCategory(endsAt: string): string {
  const sep = endsAt.indexOf(":");
  return sep > 0 ? endsAt.slice(0, sep) : endsAt || "other";
}

export function shortFlowTarget(endsAt: string): string {
  const parts = endsAt.split(":");
  return parts[parts.length - 1] || endsAt;
}

/**
 * Reorder flows round-robin across target boundary categories (e.g. ``ext``,
 * ``svc``, ``ds``, ``res``), preferring distinct ``entry_id`` values on the
 * first pass per category so top pills surface diverse flows.
 */
export function diversifyFlows<T>(
  flows: readonly T[],
  getEntryId: (item: T) => string,
  getEndsAt: (item: T) => string,
  limit = flows.length,
): T[] {
  if (flows.length <= 1 || limit <= 0) {
    return flows.slice(0, Math.max(0, limit));
  }

  const buckets = new Map<string, T[]>();
  for (const flow of flows) {
    const cat = flowTargetCategory(getEndsAt(flow));
    let bucket = buckets.get(cat);
    if (!bucket) {
      bucket = [];
      buckets.set(cat, bucket);
    }
    bucket.push(flow);
  }

  const orderedBuckets = Array.from(buckets.values());
  const result: T[] = [];
  const used = new Set<T>();
  const seenEntries = new Set<string>();

  // Pass 1: round-robin across categories, preferring unseen entry_id per category.
  let progress = true;
  while (result.length < limit && progress) {
    progress = false;
    for (const bucket of orderedBuckets) {
      if (result.length >= limit) break;
      const pick =
        bucket.find((item) => !used.has(item) && !seenEntries.has(getEntryId(item))) ??
        bucket.find((item) => !used.has(item));
      if (pick) {
        used.add(pick);
        seenEntries.add(getEntryId(pick));
        result.push(pick);
        progress = true;
      }
    }
  }

  return result;
}

export function selectDiverseFlowIndex(
  flows: readonly FlowIndexEntry[],
  limit = 4,
): FlowIndexEntry[] {
  return diversifyFlows(
    flows,
    (fl) => fl.entry_id,
    (fl) => fl.ends_at,
    limit,
  );
}
