import {
  AUDIT_ACTIONS,
  type AuditAction,
  type AuditResult,
  type ChainEntry,
} from "./types.js";

export const DEFAULT_LIMIT = 50;
export const MAX_LIMIT = 1000;

export interface QueryFilter {
  actor?: string;
  action?: AuditAction;
  bucket?: string;
  keyPrefix?: string;
  result?: AuditResult;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

export interface QueryResult {
  total: number;
  offset: number;
  limit: number;
  entries: ChainEntry[];
}

export class QueryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QueryError";
  }
}

export function isIsoTimestamp(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed);
}

export function isAuditAction(value: string): value is AuditAction {
  return (AUDIT_ACTIONS as readonly string[]).includes(value);
}

export function isAuditResult(value: string): value is AuditResult {
  return value === "allowed" || value === "denied";
}

function matches(event: {
  actor: string;
  action: AuditAction;
  bucket: string;
  key?: string;
  result: AuditResult;
  at: string;
}, filter: QueryFilter): boolean {
  if (filter.actor !== undefined && event.actor !== filter.actor) return false;
  if (filter.action !== undefined && event.action !== filter.action) return false;
  if (filter.bucket !== undefined && event.bucket !== filter.bucket) return false;
  if (filter.result !== undefined && event.result !== filter.result) return false;
  if (filter.keyPrefix !== undefined && !(event.key ?? "").startsWith(filter.keyPrefix)) return false;
  if (filter.since !== undefined && event.at < filter.since) return false;
  if (filter.until !== undefined && event.at > filter.until) return false;
  return true;
}

export function queryEntries(entries: readonly ChainEntry[], filter: QueryFilter): QueryResult {
  const { since, until, limit, offset } = filter;
  if (since !== undefined && !isIsoTimestamp(since)) {
    throw new QueryError("since must be an ISO 8601 timestamp like 2026-10-29T10:00:00Z");
  }
  if (until !== undefined && !isIsoTimestamp(until)) {
    throw new QueryError("until must be an ISO 8601 timestamp like 2026-10-29T10:00:00Z");
  }
  if (limit !== undefined && (!Number.isInteger(limit) || limit < 0)) {
    throw new QueryError("limit must be an integer greater than or equal to 0");
  }
  if (offset !== undefined && (!Number.isInteger(offset) || offset < 0)) {
    throw new QueryError("offset must be an integer greater than or equal to 0");
  }

  const effectiveLimit = Math.min(limit ?? DEFAULT_LIMIT, MAX_LIMIT);
  const effectiveOffset = offset ?? 0;
  const filtered = entries.filter((entry) => matches(entry.event, filter));
  return {
    total: filtered.length,
    offset: effectiveOffset,
    limit: effectiveLimit,
    entries: filtered.slice(effectiveOffset, effectiveOffset + effectiveLimit),
  };
}

export interface Summary {
  total: number;
  byResult: Record<AuditResult, number>;
  byAction: Record<string, number>;
  byActor: Array<{ name: string; count: number }>;
  byBucket: Array<{ name: string; count: number }>;
  window: { from: string | null; to: string | null };
}

function countsBy(entries: readonly ChainEntry[], pick: (entry: ChainEntry) => string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const entry of entries) {
    const key = pick(entry);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

function sortedCounts(counts: Map<string, number>): Array<{ name: string; count: number }> {
  return [...counts.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || (a.name < b.name ? -1 : 1));
}

export function summarize(entries: readonly ChainEntry[]): Summary {
  const byAction = countsBy(entries, (e) => e.event.action);
  const byResult = { allowed: 0, denied: 0 };
  for (const entry of entries) byResult[entry.event.result] += 1;
  return {
    total: entries.length,
    byResult,
    byAction: Object.fromEntries([...byAction.entries()].sort(([a], [b]) => (a < b ? -1 : 1))),
    byActor: sortedCounts(countsBy(entries, (e) => e.event.actor)),
    byBucket: sortedCounts(countsBy(entries, (e) => e.event.bucket)),
    window: {
      from: entries[0]?.event.at ?? null,
      to: entries.at(-1)?.event.at ?? null,
    },
  };
}
