import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { AuditLogStore } from "./store.js";
import { queryEntries, summarize, type QueryFilter, type QueryError } from "./query.js";
import { buildReport, renderReport } from "./compliance.js";
import { isAuditAction, isAuditResult, isIsoTimestamp } from "./query.js";
import type { AuditAction, AuditResult } from "./types.js";

export interface ServerOptions {
  port: number;
  token: string;
  file: string;
}

export interface RunningServer {
  port: number;
  close: () => Promise<void>;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json" });
  res.end(payload);
}

function sendText(res: ServerResponse, status: number, contentType: string, body: string): void {
  res.writeHead(status, { "content-type": contentType });
  res.end(body);
}

function tokenMatches(presented: string, token: string): boolean {
  const a = Buffer.from(presented, "utf8");
  const b = Buffer.from(token, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function authorized(req: IncomingMessage, token: string): boolean {
  const header = req.headers.authorization ?? "";
  const prefix = "Bearer ";
  if (!header.startsWith(prefix)) return false;
  return tokenMatches(header.slice(prefix.length), token);
}

function filterFromUrl(url: URL): QueryFilter {
  const filter: QueryFilter = {};
  const actor = url.searchParams.get("actor");
  if (actor) filter.actor = actor;
  const action = url.searchParams.get("action");
  if (action) {
    if (!isAuditAction(action)) throw new Error(`unknown action "${action}"`);
    filter.action = action;
  }
  const bucket = url.searchParams.get("bucket");
  if (bucket) filter.bucket = bucket;
  const keyPrefix = url.searchParams.get("keyPrefix");
  if (keyPrefix) filter.keyPrefix = keyPrefix;
  const result = url.searchParams.get("result");
  if (result) {
    if (!isAuditResult(result)) throw new Error('result must be "allowed" or "denied"');
    filter.result = result;
  }
  const since = url.searchParams.get("since");
  if (since) {
    if (!isIsoTimestamp(since)) throw new Error("since must be an ISO 8601 UTC timestamp");
    filter.since = since;
  }
  const until = url.searchParams.get("until");
  if (until) {
    if (!isIsoTimestamp(until)) throw new Error("until must be an ISO 8601 UTC timestamp");
    filter.until = until;
  }
  const limit = url.searchParams.get("limit");
  if (limit !== null) filter.limit = Number.parseInt(limit, 10);
  const offset = url.searchParams.get("offset");
  if (offset !== null) filter.offset = Number.parseInt(offset, 10);
  return filter;
}

export async function startServer(options: ServerOptions): Promise<RunningServer> {
  if (options.token.length === 0) {
    throw new Error("a non-empty bearer token is required");
  }
  const store = new AuditLogStore(options.file);
  const server: Server = createServer((req, res) => {
    void handle(req, res, store, options.token).catch(() => {
      sendJson(res, 500, { error: "internal error" });
    });
  });
  await new Promise<void>((resolve) => {
    server.listen(options.port, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : options.port;
  return {
    port,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

async function handle(
  req: IncomingMessage,
  res: ServerResponse,
  store: AuditLogStore,
  token: string,
): Promise<void> {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;

  if (route === "GET /health") {
    sendJson(res, 200, { ok: true });
    return;
  }
  if (route === "GET /stats") {
    const verdict = store.verify();
    sendJson(res, 200, {
      entries: store.length,
      integrityValid: verdict.valid,
      breakCount: verdict.breaks.length,
    });
    return;
  }
  if (route === "GET /verify") {
    const verdict = store.verify();
    sendJson(res, 200, { valid: verdict.valid, breaks: verdict.breaks });
    return;
  }
  if (route === "GET /report") {
    const report = buildReport(store.all(), new Date().toISOString());
    sendText(res, 200, "text/markdown; charset=utf-8", renderReport(report));
    return;
  }
  if (route === "GET /query") {
    try {
      const filter = filterFromUrl(url);
      sendJson(res, 200, queryEntries(store.all(), filter));
    } catch (error) {
      sendJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
    }
    return;
  }
  if (route === "POST /events") {
    if (!authorized(req, token)) {
      sendJson(res, 401, { error: "unauthorized: append requires a valid bearer token" });
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    try {
      const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const entry = store.append(parsed);
      sendJson(res, 201, { entry });
    } catch (error) {
      sendJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
    }
    return;
  }
  sendJson(res, 404, { error: `no route for ${route}` });
}

export type { QueryError };
export { summarize };
