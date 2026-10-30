import { describe, test, expect } from "bun:test";
import { computeHash, createEntry, GENESIS_HASH, verifyChain } from "../src/chain.js";
import { type AuditEvent, type ChainEntry } from "../src/types.js";

const base: AuditEvent = {
  actor: "alice",
  action: "PutObject",
  bucket: "media-prod",
  key: "a.png",
  result: "allowed",
  at: "2026-10-29T10:00:00.000Z",
};

function chain(count: number, events: AuditEvent[] = []): ChainEntry[] {
  const entries: ChainEntry[] = [];
  let prev = GENESIS_HASH;
  for (let i = 0; i < count; i++) {
    const entry = createEntry(events[i] ?? { ...base, key: `k${i}.png` }, i, prev);
    entries.push(entry);
    prev = entry.hash;
  }
  return entries;
}

describe("chain", () => {
  test("hash is deterministic and independent of property order", () => {
    const a = computeHash(0, GENESIS_HASH, base);
    const b = computeHash(0, GENESIS_HASH, {
      at: base.at, result: base.result, key: base.key, bucket: base.bucket,
      action: base.action, actor: base.actor,
    });
    expect(a).toBe(b);
  });

  test("different seq or prevHash changes the hash", () => {
    const a = computeHash(0, GENESIS_HASH, base);
    expect(computeHash(1, GENESIS_HASH, base)).not.toBe(a);
    expect(computeHash(0, "f".repeat(64), base)).not.toBe(a);
  });

  test("valid chain verifies", () => {
    const verdict = verifyChain(chain(5));
    expect(verdict.valid).toBe(true);
    expect(verdict.breaks).toEqual([]);
  });

  test("empty chain verifies (vacuously)", () => {
    expect(verifyChain([]).valid).toBe(true);
  });

  test("tampered event content is detected at that seq", () => {
    const entries = chain(3);
    const tampered = entries.map((e, i) =>
      i === 1 ? { ...e, event: { ...e.event, actor: "mallory" } } : e,
    );
    const verdict = verifyChain(tampered);
    expect(verdict.valid).toBe(false);
    expect(verdict.breaks).toEqual([
      { seq: 1, reason: "hash mismatch: entry content was altered" },
    ]);
  });

  test("removed middle entry breaks every following link", () => {
    const entries = chain(4).filter((e) => e.seq !== 1);
    const verdict = verifyChain(entries);
    expect(verdict.valid).toBe(false);
    const reasons = verdict.breaks.map((b) => b.reason).join(" | ");
    expect(reasons).toContain("sequence gap");
    expect(reasons).toContain("broken link");
  });

  test("swapped entries are detected", () => {
    const entries = chain(3);
    const swapped = [entries[0]!, entries[2]!, entries[1]!];
    expect(verifyChain(swapped).valid).toBe(false);
  });
});
