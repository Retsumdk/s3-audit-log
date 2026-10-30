import { describe, test, expect, afterAll } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLogStore } from "../src/store.js";
import { GENESIS_HASH } from "../src/chain.js";
import { AuditEventError, SalError } from "../src/types.js";

const dir = mkdtempSync(join(tmpdir(), "sal-store-"));
const file = join(dir, "audit.jsonl");
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const event = (over: Partial<Parameters<typeof AuditLogStore.prototype.append>[0]> = {}) => ({
  actor: "alice",
  action: "PutObject",
  bucket: "media-prod",
  key: "a.png",
  result: "allowed",
  at: "2026-10-29T10:00:00.000Z",
  ...over,
});

describe("AuditLogStore", () => {
  test("empty store starts at genesis with zero entries", () => {
    const store = new AuditLogStore(join(dir, "fresh.jsonl"));
    expect(store.length).toBe(0);
    expect(store.tailHash()).toBe(GENESIS_HASH);
    expect(store.verify().valid).toBe(true);
  });

  test("append chains entries and persists them", () => {
    const store = new AuditLogStore(file);
    const first = store.append(event());
    const second = store.append(event({ actor: "bob", action: "GetObject" }));
    expect(first.seq).toBe(0);
    expect(first.prevHash).toBe(GENESIS_HASH);
    expect(second.seq).toBe(1);
    expect(second.prevHash).toBe(first.hash);
    expect(store.length).toBe(2);
    expect(store.verify().valid).toBe(true);

    const raw = readFileSync(file, "utf8").trimEnd().split("\n");
    expect(raw).toHaveLength(2);
    expect(JSON.parse(raw[1]!).hash).toBe(second.hash);
  });

  test("a new instance rehydrates from disk and keeps appending", () => {
    const reloaded = new AuditLogStore(file);
    expect(reloaded.length).toBe(2);
    const third = reloaded.append(event({ actor: "ci", action: "ListObjects" }));
    expect(third.seq).toBe(2);
    expect(third.prevHash).toBe(new AuditLogStore(file).all()[1]!.hash);
    expect(new AuditLogStore(file).verify().valid).toBe(true);
  });

  test("denied events require a reason", () => {
    const store = new AuditLogStore(join(dir, "reason.jsonl"));
    expect(() => store.append(event({ result: "denied" })))
      .toThrow(new AuditEventError("denied events require a non-empty reason"));
    expect(() => store.append(event({ result: "denied", reason: "policy: encryption required" }))).not.toThrow();
  });

  test("unknown actions are rejected", () => {
    const store = new AuditLogStore(join(dir, "actions.jsonl"));
    expect(() => store.append(event({ action: "StealData" as never })))
      .toThrow(new AuditEventError("unknown action: StealData"));
  });

  test("invalid timestamps, actors, buckets, and byte counts are rejected", () => {
    const store = new AuditLogStore(join(dir, "invalid.jsonl"));
    expect(() => store.append(event({ at: "not-a-date" }))).toThrow(AuditEventError);
    expect(() => store.append(event({ actor: "" }))).toThrow(AuditEventError);
    expect(() => store.append(event({ bucket: "" }))).toThrow(AuditEventError);
    expect(() => store.append(event({ bytes: -5 }))).toThrow(AuditEventError);
    expect(() => store.append(event({ bytes: 1.5 }))).toThrow(AuditEventError);
    expect(() => store.append("nope" as never)).toThrow(AuditEventError);
    expect(store.length).toBe(0);
  });

  test("tampered on-disk entry is detected by verify", () => {
    const tamperFile = join(dir, "tampered.jsonl");
    const store = new AuditLogStore(tamperFile);
    store.append(event());
    store.append(event({ actor: "bob", action: "DeleteObject", key: "b.png" }));
    const lines = readFileSync(tamperFile, "utf8").trimEnd().split("\n");
    const first = JSON.parse(lines[0]!) as Record<string, unknown>;
    const forged = { ...first, event: { ...(first.event as Record<string, unknown>), actor: "mallory" } };
    writeFileSync(tamperFile, `${JSON.stringify(forged)}\n${lines[1]}\n`, "utf8");

    const verdict = new AuditLogStore(tamperFile).verify();
    expect(verdict.valid).toBe(false);
    expect(verdict.breaks).toEqual([
      { seq: 0, reason: "hash mismatch: entry content was altered" },
    ]);
  });

  test("corrupt JSON lines throw a coded SalError", () => {
    const bad = join(dir, "bad.jsonl");
    writeFileSync(bad, "{not json}\n", "utf8");
    try {
      new AuditLogStore(bad);
      throw new Error("expected load to throw");
    } catch (error) {
      expect(error).toBeInstanceOf(SalError);
      expect((error as SalError).code).toBe("STORE_CORRUPT");
    }
  });
});
