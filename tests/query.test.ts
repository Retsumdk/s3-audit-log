import { describe, test, expect } from "bun:test";
import { queryEntries, summarize, DEFAULT_LIMIT, MAX_LIMIT } from "../src/query.js";
import { createEntry, GENESIS_HASH } from "../src/chain.js";
import { type AuditEvent, type ChainEntry } from "../src/types.js";

const events: AuditEvent[] = [
  { actor: "alice", action: "PutObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:00:00Z", bytes: 100 },
  { actor: "alice", action: "GetObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:05:00Z" },
  { actor: "bob", action: "DeleteObject", bucket: "media-prod", key: "b.png", result: "allowed", at: "2026-10-29T10:10:00Z" },
  { actor: "bob", action: "PutObject", bucket: "private-vault", key: "private/x.pem", result: "denied", reason: "policy: encryption required", at: "2026-10-29T10:15:00Z" },
  { actor: "carol", action: "ListObjects", bucket: "backups", result: "allowed", at: "2026-10-30T09:00:00Z" },
];

const entries: ChainEntry[] = events.map((event, i) => createEntry(event, i, i === 0 ? GENESIS_HASH : ""));

describe("queryEntries", () => {
  test("no filter returns everything paginated", () => {
    const result = queryEntries(entries, {});
    expect(result.total).toBe(5);
    expect(result.entries).toHaveLength(5);
    expect(result.offset).toBe(0);
    expect(result.limit).toBe(DEFAULT_LIMIT);
  });

  test("filters by actor, action, bucket, and result", () => {
    expect(queryEntries(entries, { actor: "alice" }).total).toBe(2);
    expect(queryEntries(entries, { action: "DeleteObject" }).total).toBe(1);
    expect(queryEntries(entries, { bucket: "media-prod" }).total).toBe(3);
    expect(queryEntries(entries, { result: "denied" }).total).toBe(1);
  });

  test("keyPrefix matches the start of the key", () => {
    expect(queryEntries(entries, { keyPrefix: "private/" }).total).toBe(1);
    expect(queryEntries(entries, { keyPrefix: "images/" }).total).toBe(0);
  });

  test("time window is inclusive on both ends", () => {
    expect(queryEntries(entries, { since: "2026-10-29T10:10:00Z", until: "2026-10-29T10:15:00Z" }).total).toBe(2);
    expect(queryEntries(entries, { since: "2026-10-30T00:00:00Z" }).total).toBe(1);
  });

  test("filters combine with AND", () => {
    const result = queryEntries(entries, { actor: "bob", result: "denied" });
    expect(result.total).toBe(1);
    expect(result.entries[0]!.event.action).toBe("PutObject");
  });

  test("offset and limit paginate deterministically", () => {
    const page = queryEntries(entries, { offset: 2, limit: 2 });
    expect(page.total).toBe(5);
    expect(page.entries.map((e) => e.seq)).toEqual([2, 3]);
  });

  test("limit above MAX_LIMIT is clamped", () => {
    expect(queryEntries(entries, { limit: 100_000 }).limit).toBe(MAX_LIMIT);
  });

  test("non-numeric pagination throws a QueryError", () => {
    expect(() => queryEntries(entries, { limit: Number.NaN })).toThrow(/limit must be an integer/);
    expect(() => queryEntries(entries, { offset: 1.5 })).toThrow(/offset must be an integer/);
  });

  test("invalid time bounds throw a QueryError", () => {
    expect(() => queryEntries(entries, { since: "yesterday" })).toThrow(/since must be an ISO 8601 timestamp/);
    expect(() => queryEntries(entries, { until: "2026-13-01T00:00:00Z" })).toThrow(/until must be an ISO 8601 timestamp/);
  });
});

describe("summarize", () => {
  test("counts are grouped and sorted deterministically", () => {
    const summary = summarize(entries);
    expect(summary.total).toBe(5);
    expect(summary.byResult).toEqual({ allowed: 4, denied: 1 });
    expect(summary.byAction.PutObject).toBe(2);
    expect(summary.byAction.DeleteObject).toBe(1);
    expect(summary.byActor).toEqual([
      { name: "alice", count: 2 },
      { name: "bob", count: 2 },
      { name: "carol", count: 1 },
    ]);
    expect(summary.byBucket).toEqual([
      { name: "media-prod", count: 3 },
      { name: "backups", count: 1 },
      { name: "private-vault", count: 1 },
    ]);
    expect(summary.window.from).toBe("2026-10-29T10:00:00Z");
    expect(summary.window.to).toBe("2026-10-30T09:00:00Z");
  });

  test("empty input yields zeroed summary", () => {
    const summary = summarize([]);
    expect(summary.total).toBe(0);
    expect(summary.byActor).toEqual([]);
    expect(summary.window.from).toBeNull();
    expect(summary.window.to).toBeNull();
  });
});
