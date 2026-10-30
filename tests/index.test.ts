import { describe, test, expect } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as pkg from "../src/index.js";

describe("s3-audit-log public API", () => {
  test("exports the library surface", () => {
    expect(typeof pkg.AuditLogStore).toBe("function");
    expect(typeof pkg.createEntry).toBe("function");
    expect(typeof pkg.verifyChain).toBe("function");
    expect(typeof pkg.queryEntries).toBe("function");
    expect(typeof pkg.summarize).toBe("function");
    expect(typeof pkg.buildReport).toBe("function");
    expect(typeof pkg.detectAnomalies).toBe("function");
    expect(typeof pkg.renderReport).toBe("function");
    expect(typeof pkg.startServer).toBe("function");
    expect(pkg.GENESIS_HASH).toHaveLength(64);
  });

  test("end-to-end: store -> query -> report", () => {
    const dir = mkdtempSync(join(tmpdir(), "sal-index-"));
    try {
      const store = new pkg.AuditLogStore(join(dir, "audit.jsonl"));
      store.append({ actor: "alice", action: "PutObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:00:00Z" });
      store.append({ actor: "bob", action: "GetObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:05:00Z" });
      expect(store.verify().valid).toBe(true);
      expect(pkg.queryEntries(store.all(), { actor: "bob" }).total).toBe(1);
      const report = pkg.buildReport(store.all(), "2026-10-30T00:00:00Z");
      expect(report.totalEvents).toBe(2);
      expect(report.integrity.valid).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
