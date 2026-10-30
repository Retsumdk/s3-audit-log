import { verifyChain } from "./chain.js";
import type { ChainEntry } from "./types.js";

export interface Anomaly {
  type: "denied-write-burst" | "off-hours-delete" | "sensitive-delete";
  seq: number;
  detail: string;
}

export interface ComplianceReport {
  generatedAt: string;
  totalEvents: number;
  window: { from: string | null; to: string | null };
  integrity: { valid: boolean; breakCount: number };
  allowed: number;
  denied: number;
  byAction: Record<string, { allowed: number; denied: number }>;
  topActors: Array<{ name: string; count: number }>;
  topBuckets: Array<{ name: string; count: number }>;
  deletedKeys: string[];
  anomalies: Anomaly[];
}

export const SENSITIVE_PREFIXES = ["private/", "secrets/", "keys/"] as const;
const BURST_WINDOW_MS = 60_000;
const BURST_THRESHOLD = 3;
const OFF_HOURS_START = 8;
const OFF_HOURS_END = 18;

export function buildReport(entries: readonly ChainEntry[], generatedAt: string): ComplianceReport {
  const verdict = verifyChain(entries);
  const byAction: Record<string, { allowed: number; denied: number }> = {};
  const actors = new Map<string, number>();
  const buckets = new Map<string, number>();
  const deletedKeys: string[] = [];
  let allowed = 0;
  let denied = 0;
  for (const { event } of entries) {
    const slot = (byAction[event.action] ??= { allowed: 0, denied: 0 });
    slot[event.result] += 1;
    if (event.result === "allowed") allowed += 1;
    else denied += 1;
    actors.set(event.actor, (actors.get(event.actor) ?? 0) + 1);
    buckets.set(event.bucket, (buckets.get(event.bucket) ?? 0) + 1);
    if (event.action === "DeleteObject" && event.key !== undefined && !deletedKeys.includes(event.key)) {
      deletedKeys.push(event.key);
    }
  }
  return {
    generatedAt,
    totalEvents: entries.length,
    window: {
      from: entries[0]?.event.at ?? null,
      to: entries.at(-1)?.event.at ?? null,
    },
    integrity: { valid: verdict.valid, breakCount: verdict.breaks.length },
    allowed,
    denied,
    byAction,
    topActors: rank(actors),
    topBuckets: rank(buckets),
    deletedKeys,
    anomalies: detectAnomalies(entries),
  };
}

function rank(counts: Map<string, number>): Array<{ name: string; count: number }> {
  return [...counts.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

export function detectAnomalies(entries: readonly ChainEntry[]): Anomaly[] {
  const anomalies: Anomaly[] = [];
  const deniedWrites = new Map<string, Array<{ at: number; seq: number }>>();
  for (const { seq, event } of entries) {
    if (event.action === "PutObject" && event.result === "denied") {
      const stamps = deniedWrites.get(event.actor) ?? [];
      stamps.push({ at: Date.parse(event.at), seq });
      const now = Date.parse(event.at);
      const withinWindow = stamps.filter((stamp) => now - stamp.at <= BURST_WINDOW_MS);
      if (withinWindow.length >= BURST_THRESHOLD && !anomalies.some((a) => a.type === "denied-write-burst" && a.detail.startsWith(`actor ${event.actor} `))) {
        const first = withinWindow[0];
        if (first !== undefined) {
          anomalies.push({
            type: "denied-write-burst",
            seq: first.seq,
            detail: `actor ${event.actor} was denied ${withinWindow.length} PutObject calls within ${BURST_WINDOW_MS / 1000}s`,
          });
        }
      }
      deniedWrites.set(event.actor, withinWindow);
      continue;
    }
    if (event.action === "DeleteObject" && event.result === "allowed") {
      const hour = Number(event.at.slice(11, 13));
      if (hour < OFF_HOURS_START || hour >= OFF_HOURS_END) {
        anomalies.push({
          type: "off-hours-delete",
          seq,
          detail: `${event.actor} deleted ${event.bucket}/${event.key ?? "*"} at ${event.at.slice(11, 16)} UTC`,
        });
      }
      const key = event.key ?? "";
      if (SENSITIVE_PREFIXES.some((p) => key.startsWith(p))) {
        anomalies.push({
          type: "sensitive-delete",
          seq,
          detail: `${event.actor} deleted sensitive key ${event.bucket}/${key}`,
        });
      }
    }
  }
  return anomalies.sort((a, b) => a.seq - b.seq);
}

export function renderReport(report: ComplianceReport): string {
  const lines: string[] = [];
  lines.push("# S3 Audit Compliance Report");
  lines.push("");
  lines.push(`Generated: ${report.generatedAt}`);
  lines.push(`Total events: ${report.totalEvents} (${report.window.from ?? "n/a"} to ${report.window.to ?? "n/a"})`);
  lines.push(`Integrity: ${report.integrity.valid ? "VALID" : `TAMPERED (${report.integrity.breakCount} breaks)`}`);
  lines.push(`Results: ${report.allowed} allowed, ${report.denied} denied`);
  lines.push("");
  lines.push("## Activity by action");
  lines.push("");
  lines.push("| Action | Allowed | Denied |");
  lines.push("| --- | --- | --- |");
  for (const action of Object.keys(report.byAction).sort()) {
    const slot = report.byAction[action];
    if (slot === undefined) continue;
    lines.push(`| ${action} | ${slot.allowed} | ${slot.denied} |`);
  }
  lines.push("");
  lines.push("## Top actors");
  lines.push("");
  for (const { name, count } of report.topActors) {
    lines.push(`- ${name}: ${count}`);
  }
  lines.push("");
  lines.push("## Top buckets");
  lines.push("");
  for (const { name, count } of report.topBuckets) {
    lines.push(`- ${name}: ${count}`);
  }
  lines.push("");
  lines.push("## Deleted keys");
  lines.push("");
  if (report.deletedKeys.length === 0) {
    lines.push("- none");
  } else {
    for (const key of report.deletedKeys) {
      lines.push(`- ${key}`);
    }
  }
  lines.push("");
  lines.push(`## Anomalies (${report.anomalies.length})`);
  lines.push("");
  if (report.anomalies.length === 0) {
    lines.push("- none");
  } else {
    for (const anomaly of report.anomalies) {
      lines.push(`- [seq ${anomaly.seq}] ${anomaly.type}: ${anomaly.detail}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}
