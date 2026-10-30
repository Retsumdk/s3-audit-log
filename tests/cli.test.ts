import { describe, test, expect, afterAll } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli.js";
import { DEMO_OUTPUT } from "../src/demo-output.js";
import { runDemo } from "../src/demo.js";

const dir = mkdtempSync(join(tmpdir(), "sal-cli-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const file = join(dir, "audit.jsonl");
const args = (...extra: string[]) => ["--file", file, ...extra];
const eventArgs = ["--actor", "alice", "--action", "PutObject", "--bucket", "media-prod", "--key", "a.png", "--result", "allowed", "--at", "2026-10-29T10:00:00Z", "--bytes", "100"];

describe("cli", () => {
  test("append creates the log and prints the entry", async () => {
    const exit = await runCli(["append", ...args(...eventArgs)]);
    expect(exit).toBe(0);
    const raw = readFileSync(file, "utf8").trimEnd().split("\n");
    expect(raw).toHaveLength(1);
    expect(JSON.parse(raw[0]!).seq).toBe(0);
  });

  test("append with a tampered chain refuses to extend it", async () => {
    const tampered = join(dir, "tampered.jsonl");
    await runCli(["append", "--file", tampered, ...eventArgs]);
    const raw = readFileSync(tampered, "utf8");
    const forged = JSON.parse(raw);
    forged.event.actor = "mallory";
    const { writeFileSync } = await import("node:fs");
    writeFileSync(tampered, `${JSON.stringify(forged)}\n`, "utf8");
    const exit = await runCli(["append", "--file", tampered, ...eventArgs]);
    expect(exit).toBe(4);
  });

  test("denied append without --reason fails with exit 3", async () => {
    const exit = await runCli(["append", ...args("--actor", "bob", "--action", "PutObject", "--bucket", "b", "--result", "denied", "--at", "2026-10-29T10:01:00Z")]);
    expect(exit).toBe(3);
  });

  test("query prints matching entries and supports --json", async () => {
    const human = await runCli(["query", ...args("--actor", "alice")]);
    expect(human).toBe(0);
    const json = await runCli(["query", ...args("--actor", "alice", "--json")]);
    expect(json).toBe(0);
  });

  test("verify exits 0 on a clean log and 4 on a broken one", async () => {
    expect(await runCli(["verify", ...args()])).toBe(0);
    const exit = await runCli(["verify", "--file", join(dir, "tampered.jsonl")]);
    expect(exit).toBe(4);
  });

  test("verify detects a corrupt file with exit 3", async () => {
    const bad = join(dir, "bad.jsonl");
    const { writeFileSync } = await import("node:fs");
    writeFileSync(bad, "{oops}\n", "utf8");
    expect(await runCli(["verify", "--file", bad])).toBe(3);
  });

  test("report exits 0", async () => {
    expect(await runCli(["report", ...args("--generated-at", "2026-10-30T00:00:00Z")])).toBe(0);
  });

  test("demo exits 0 and matches the checked-in output", async () => {
    const exit = await runCli(["demo"]);
    expect(exit).toBe(0);
    expect(runDemo()).toBe(DEMO_OUTPUT);
  });

  test("no command prints usage and exits 2", async () => {
    expect(await runCli([])).toBe(2);
  });

  test("unknown command exits 2 with guidance", async () => {
    expect(await runCli(["frobnicate"])).toBe(2);
  });

  test("append missing --actor exits 2", async () => {
    expect(await runCli(["append", "--file", file, "--action", "PutObject", "--bucket", "b", "--at", "2026-10-29T10:00:00Z"])).toBe(2);
  });

  test("query invalid limit exits 2", async () => {
    expect(await runCli(["query", ...args("--limit", "zero")])).toBe(2);
  });

  test("query invalid since exits 2", async () => {
    expect(await runCli(["query", ...args("--since", "yesterday")])).toBe(2);
  });
});
