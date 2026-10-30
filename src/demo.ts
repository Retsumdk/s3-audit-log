import { buildReport, renderReport } from "./compliance.js";
import { createEntry, verifyChain } from "./chain.js";
import { queryEntries, summarize } from "./query.js";
import { DEMO_OUTPUT } from "./demo-output.js";
import { type AuditEvent, type ChainEntry } from "./types.js";

const EVENTS: readonly AuditEvent[] = [
  { actor: "alice", action: "PutObject", bucket: "media-prod", key: "images/logo.png", result: "allowed", at: "2026-10-29T09:00:00Z", bytes: 20480, sourceIp: "10.0.4.1" },
  { actor: "alice", action: "GetObject", bucket: "media-prod", key: "images/logo.png", result: "allowed", at: "2026-10-29T09:05:00Z", sourceIp: "10.0.4.1" },
  { actor: "bob", action: "ListObjects", bucket: "media-prod", result: "allowed", at: "2026-10-29T09:30:00Z", sourceIp: "10.0.4.2" },
  { actor: "bob", action: "GetObject", bucket: "media-prod", key: "images/logo.png", result: "allowed", at: "2026-10-29T09:31:00Z", sourceIp: "10.0.4.2" },
  { actor: "ci-deployer", action: "PutObject", bucket: "media-prod", key: "build/app-1.4.2.tar.gz", result: "allowed", at: "2026-10-29T10:00:00Z", bytes: 9_437_184, sourceIp: "10.0.9.2" },
  { actor: "alice", action: "HeadObject", bucket: "backups", key: "db.sql", result: "allowed", at: "2026-10-29T10:15:00Z", sourceIp: "10.0.4.1" },
  { actor: "bob", action: "PutObject", bucket: "media-prod", key: "docs/readme-v2.md", result: "denied", reason: "write disabled for contractors", at: "2026-10-29T11:00:00Z", sourceIp: "10.0.4.2" },
  { actor: "ghost", action: "PutObject", bucket: "private-vault", key: "notes.txt", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:00Z", sourceIp: "203.0.113.9" },
  { actor: "ghost", action: "PutObject", bucket: "private-vault", key: "notes.txt", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:20Z", sourceIp: "203.0.113.9" },
  { actor: "ghost", action: "PutObject", bucket: "private-vault", key: "notes.txt", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:40Z", sourceIp: "203.0.113.9" },
  { actor: "ghost", action: "GetObject", bucket: "private-vault", key: "private/keys/master.pem", result: "denied", reason: "key not authorized for prefix", at: "2026-10-29T14:05:00Z", sourceIp: "203.0.113.9" },
  { actor: "ghost", action: "ListObjects", bucket: "private-vault", result: "allowed", at: "2026-10-29T14:06:00Z", sourceIp: "203.0.113.9" },
  { actor: "alice", action: "CopyObject", bucket: "media-prod", key: "images/banner.png", result: "allowed", at: "2026-10-29T15:00:00Z", sourceIp: "10.0.4.1" },
  { actor: "bob", action: "HeadObject", bucket: "media-prod", key: "build/app-1.4.2.tar.gz", result: "allowed", at: "2026-10-29T15:30:00Z", sourceIp: "10.0.4.2" },
  { actor: "ci-deployer", action: "PutObject", bucket: "backups", key: "db.sql", result: "allowed", at: "2026-10-29T16:00:00Z", bytes: 51_200, sourceIp: "10.0.9.2" },
  { actor: "ci-deployer", action: "DeleteObject", bucket: "backups", key: "db.sql.old", result: "allowed", at: "2026-10-29T03:15:00Z", sourceIp: "10.0.9.2" },
  { actor: "ghost", action: "DeleteObject", bucket: "private-vault", key: "private/keys/master.pem", result: "allowed", at: "2026-10-29T14:10:00Z", sourceIp: "203.0.113.9" },
  { actor: "alice", action: "GetObject", bucket: "media-prod", key: "images/banner.png", result: "allowed", at: "2026-10-29T16:30:00Z", sourceIp: "10.0.4.1" },
  { actor: "bob", action: "GetObject", bucket: "media-prod", key: "docs/readme-v2.md", result: "denied", reason: "object does not exist", at: "2026-10-29T17:00:00Z", sourceIp: "10.0.4.2" },
  { actor: "alice", action: "PutObject", bucket: "backups", key: "db.sql", result: "allowed", at: "2026-10-29T17:30:00Z", bytes: 51_377, sourceIp: "10.0.4.1" },
];

export function buildDemoChain(): ChainEntry[] {
  const entries: ChainEntry[] = [];
  let prevHash = "0".repeat(64);
  EVENTS.forEach((event, seq) => {
    const entry = createEntry(event, seq, prevHash);
    entries.push(entry);
    prevHash = entry.hash;
  });
  return entries;
}

export function demoReportGeneratedAt(): string {
  return "2026-10-30T00:00:00Z";
}

export function renderDemo(): string {
  const entries = buildDemoChain();
  const lines: string[] = [];
  lines.push("s3-audit-log demo");
  lines.push("=================");
  lines.push(`In-memory chain: ${entries.length} entries`);
  const verdict = verifyChain(entries);
  lines.push(`Integrity: ${verdict.valid ? "VALID" : "TAMPERED"} (${verdict.breaks.length} breaks)`);
  const summary = summarize(entries);
  const actions = Object.keys(summary.byAction).sort();
  lines.push(`Actions: ${actions.map((a) => `${a}=${summary.byAction[a]}`).join(" ")}`);
  lines.push(`Results: allowed=${summary.byResult.allowed} denied=${summary.byResult.denied}`);
  lines.push(`Top actors: ${summary.byActor.map((a) => `${a.name}=${a.count}`).join(", ")}`);
  const ghostDenied = queryEntries(entries, { actor: "ghost", result: "denied" });
  lines.push(`Sample query (actor=ghost, result=denied): ${ghostDenied.total} entries`);
  const report = buildReport(entries, demoReportGeneratedAt());
  lines.push(`Anomalies (${report.anomalies.length}):`);
  for (const anomaly of report.anomalies) {
    lines.push(`- [seq ${anomaly.seq}] ${anomaly.type}: ${anomaly.detail}`);
  }
  lines.push(`Compliance report: ${renderReport(report).split("\n").length} lines`);
  return lines.join("\n");
}

export function runDemo(): string {
  const output = renderDemo();
  if (output !== DEMO_OUTPUT) {
    throw new Error("demo output drifted from the checked-in DEMO_OUTPUT constant — regenerate it");
  }
  process.stdout.write(`${output}\n`);
  return output;
}
