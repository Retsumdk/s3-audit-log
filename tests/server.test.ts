import { describe, test, expect, afterAll } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startServer } from "../src/server.js";
import { runDemo } from "../src/demo.js";

const dir = mkdtempSync(join(tmpdir(), "sal-server-"));
const file = join(dir, "audit.jsonl");
writeFileSync(file, "", "utf8");
afterAll(() => rmSync(dir, { recursive: true, force: true }));

let running: Awaited<ReturnType<typeof startServer>> | undefined;
const TOKEN = "test-token-0123456789abcdef";

afterAll(async () => {
  await running?.close();
});

async function postEvent(body: unknown, auth = TOKEN): Promise<{ status: number; json: unknown }> {
  const response = await fetch(`http://127.0.0.1:${running!.port}/events`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(auth ? { authorization: `Bearer ${auth}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: response.status, json: await response.json() };
}

describe("server end-to-end", () => {
  test("health and stats are public", async () => {
    running = await startServer({ port: 0, token: TOKEN, file });
    const health = await fetch(`http://127.0.0.1:${running.port}/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true });

    const stats = await fetch(`http://127.0.0.1:${running.port}/stats`);
    expect(stats.status).toBe(200);
    expect(await stats.json()).toEqual({ entries: 0, integrityValid: true, breakCount: 0 });
  });

  test("appending without a token is rejected (401)", async () => {
    const noHeader = await postEvent({ actor: "alice", action: "PutObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:00:00Z" }, "");
    expect(noHeader.status).toBe(401);
    const wrongToken = await postEvent({ actor: "alice", action: "PutObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:00:00Z" }, "wrong");
    expect(wrongToken.status).toBe(401);
  });

  test("authenticated append persists and is queryable over HTTP", async () => {
    const created = await postEvent({ actor: "alice", action: "PutObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:00:00Z", bytes: 100 });
    expect(created.status).toBe(201);
    expect((created.json as { entry: { seq: number } }).entry.seq).toBe(0);

    await postEvent({ actor: "bob", action: "GetObject", bucket: "media-prod", key: "a.png", result: "allowed", at: "2026-10-29T10:05:00Z" });

    const query = await fetch(`http://127.0.0.1:${running!.port}/query?actor=bob`);
    expect(query.status).toBe(200);
    const body = (await query.json()) as { total: number; entries: Array<{ event: { action: string } }> };
    expect(body.total).toBe(1);
    expect(body.entries[0]!.event.action).toBe("GetObject");
  });

  test("invalid events return 400 with the reason", async () => {
    const bad = await postEvent({ actor: "alice", action: "StealData", bucket: "b", result: "allowed", at: "2026-10-29T10:00:00Z" });
    expect(bad.status).toBe(400);
    expect((bad.json as { error: string }).error).toContain("unknown action");
  });

  test("verify and report endpoints work", async () => {
    const verify = await fetch(`http://127.0.0.1:${running!.port}/verify`);
    expect(verify.status).toBe(200);
    expect((await verify.json())).toEqual({ valid: true, breaks: [] });

    const report = await fetch(`http://127.0.0.1:${running!.port}/report`);
    expect(report.status).toBe(200);
    expect(report.headers.get("content-type")).toContain("text/markdown");
    expect(await report.text()).toContain("# S3 Audit Compliance Report");
  });

  test("unknown routes return 404", async () => {
    const missing = await fetch(`http://127.0.0.1:${running!.port}/nope`);
    expect(missing.status).toBe(404);
  });

  test("demo output is byte-identical across runs", () => {
    expect(runDemo()).toBe(runDemo());
  });
});
