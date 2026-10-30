import { describe, test, expect } from "bun:test";
import { buildReport, detectAnomalies, renderReport } from "../src/compliance.js";
import { createEntry, GENESIS_HASH } from "../src/chain.js";
import { type AuditEvent, type ChainEntry } from "../src/types.js";

function mk(events: AuditEvent[]): ChainEntry[] {
  const entries: ChainEntry[] = [];
  let prev = GENESIS_HASH;
  events.forEach((event, i) => {
    const entry = createEntry(event, i, prev);
    entries.push(entry);
    prev = entry.hash;
  });
  return entries;
}

const event = (over: Partial<AuditEvent> & Pick<AuditEvent, "actor" | "action" | "at">): AuditEvent => ({
  bucket: "media-prod",
  result: "allowed",
  ...over,
});

describe("detectAnomalies", () => {
  test("denied write bursts are reported once per actor", () => {
    const entries = mk([
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:00Z" }),
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:20Z" }),
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:40Z" }),
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:09:00Z" }),
    ]);
    const anomalies = detectAnomalies(entries);
    const bursts = anomalies.filter((a) => a.type === "denied-write-burst");
    expect(bursts).toHaveLength(1);
    expect(bursts[0]!.seq).toBe(0);
  });

  test("denied writes spaced beyond the window do not burst", () => {
    const entries = mk([
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:00:00Z" }),
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:02:00Z" }),
      event({ actor: "ghost", action: "PutObject", result: "denied", reason: "signature invalid", at: "2026-10-29T14:04:00Z" }),
    ]);
    expect(detectAnomalies(entries).filter((a) => a.type === "denied-write-burst")).toHaveLength(0);
  });

  test("off-hours deletes are flagged", () => {
    const entries = mk([
      event({ actor: "ci", action: "DeleteObject", key: "db.sql", at: "2026-10-29T03:15:00Z" }),
      event({ actor: "ci", action: "DeleteObject", key: "cache.tmp", at: "2026-10-29T12:15:00Z" }),
    ]);
    const flagged = detectAnomalies(entries).filter((a) => a.type === "off-hours-delete");
    expect(flagged).toHaveLength(1);
    expect(flagged[0]!.detail).toContain("03:15 UTC");
  });

  test("deletes under sensitive prefixes are flagged", () => {
    const entries = mk([
      event({ actor: "ghost", action: "DeleteObject", bucket: "private-vault", key: "private/keys/master.pem", at: "2026-10-29T14:10:00Z" }),
      event({ actor: "ghost", action: "DeleteObject", bucket: "media-prod", key: "public/roster.txt", at: "2026-10-29T14:11:00Z" }),
    ]);
    const flagged = detectAnomalies(entries).filter((a) => a.type === "sensitive-delete");
    expect(flagged).toHaveLength(1);
    expect(flagged[0]!.detail).toContain("private/keys/master.pem");
  });
});

describe("buildReport + renderReport", () => {
  test("report aggregates integrity, actions, actors, and anomalies", () => {
    const entries = mk([
      event({ actor: "alice", action: "PutObject", key: "a.png", at: "2026-10-29T10:00:00Z" }),
      event({ actor: "bob", action: "DeleteObject", key: "b.png", at: "2026-10-29T11:00:00Z" }),
      event({ actor: "bob", action: "DeleteObject", bucket: "private-vault", key: "private/k.pem", at: "2026-10-29T11:05:00Z" }),
    ]);
    const report = buildReport(entries, "2026-10-30T00:00:00Z");
    expect(report.generatedAt).toBe("2026-10-30T00:00:00Z");
    expect(report.totalEvents).toBe(3);
    expect(report.integrity).toEqual({ valid: true, breakCount: 0 });
    expect(report.byAction.DeleteObject).toEqual({ allowed: 2, denied: 0 });
    expect(report.topActors[0]).toEqual({ name: "bob", count: 2 });
    expect(report.deletedKeys.sort()).toEqual(["b.png", "private/k.pem"]);
    expect(report.anomalies.some((a) => a.type === "sensitive-delete")).toBe(true);
  });

  test("empty log produces a valid empty report", () => {
    const report = buildReport([], "2026-10-30T00:00:00Z");
    expect(report.totalEvents).toBe(0);
    expect(report.window).toEqual({ from: null, to: null });
    expect(report.integrity.valid).toBe(true);
  });

  test("render is deterministic and includes the important facts", () => {
    const entries = mk([
      event({ actor: "alice", action: "PutObject", key: "a.png", at: "2026-10-29T10:00:00Z" }),
      event({ actor: "bob", action: "GetObject", key: "a.png", at: "2026-10-29T10:01:00Z" }),
    ]);
    const a = renderReport(buildReport(entries, "2026-10-30T00:00:00Z"));
    const b = renderReport(buildReport(entries, "2026-10-30T00:00:00Z"));
    expect(a).toBe(b);
    expect(a).toContain("# S3 Audit Compliance Report");
    expect(a).toContain("Total events: 2");
    expect(a).toContain("Integrity: VALID");
    expect(a).toContain("| PutObject | 1 | 0 |");
  });
});
