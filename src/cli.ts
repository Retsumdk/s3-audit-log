import { runDemo } from "./demo.js";
import { AuditLogStore } from "./store.js";
import { queryEntries, isAuditAction, isAuditResult, QueryError } from "./query.js";
import { buildReport, renderReport } from "./compliance.js";
import { startServer } from "./server.js";
import { AuditEventError, SalError, type AuditAction, type AuditResult } from "./types.js";
import { verifyChain } from "./chain.js";

export class CliError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliError";
  }
}

export const USAGE = `sal - s3-audit-log: tamper-proof audit log for object-storage activity

Usage:
  sal append --file <path> --actor <name> --action <action> --bucket <bucket>
             [--key <key>] [--result allowed|denied] [--reason <why>]
             [--source-ip <ip>] [--bytes <n>]
  sal query  --file <path> [--actor <name>] [--action <action>] [--bucket <bucket>]
             [--key-prefix <prefix>] [--result allowed|denied] [--since <ts>]
             [--until <ts>] [--limit <n>] [--offset <n>] [--json]
  sal verify --file <path>
  sal report --file <path> [--generated-at <ts>]
  sal serve  --file <path> --token <secret> [--port <n>]
  sal demo

Actions: PutObject GetObject DeleteObject ListObjects CopyObject HeadObject
Exit codes: 0 ok, 2 usage/input error, 3 data error, 4 integrity failure`;

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | true | undefined>;
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | true | undefined> = {};
  let index = 0;
  while (index < argv.length) {
    const arg = argv[index] ?? "";
    if (arg.startsWith("--")) {
      const body = arg.slice(2);
      const eq = body.indexOf("=");
      if (eq >= 0) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
      } else if (index + 1 < argv.length && argv[index + 1] !== undefined && !argv[index + 1]!.startsWith("--")) {
        flags[body] = argv[index + 1]!;
        index += 1;
      } else {
        flags[body] = true;
      }
    } else {
      positionals.push(arg);
    }
    index += 1;
  }
  return { positionals, flags };
}

function requiredFlag(flags: Record<string, string | true | undefined>, name: string): string {
  const value = flags[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new CliError(`missing required option --${name}`);
  }
  return value;
}

function optionalFlag(flags: Record<string, string | true | undefined>, name: string): string | undefined {
  const value = flags[name];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function parseCliInt(flags: Record<string, string | true | undefined>, name: string): number | undefined {
  const raw = optionalFlag(flags, name);
  if (raw === undefined) return undefined;
  const value = Number.parseInt(raw, 10);
  if (!Number.isInteger(value) || value < 0) {
    throw new CliError(`--${name} must be a non-negative integer`);
  }
  return value;
}

function printJson(value: unknown): void {
  console.log(JSON.stringify(value, null, 2));
}

function actionFlag(flags: Record<string, string | true | undefined>): AuditAction {
  const raw = requiredFlag(flags, "action");
  if (!isAuditAction(raw)) {
    throw new CliError(`unknown action "${raw}"`);
  }
  return raw;
}

function resultFlag(flags: Record<string, string | true | undefined>): AuditResult {
  const raw = optionalFlag(flags, "result");
  if (raw === undefined) return "allowed";
  if (!isAuditResult(raw)) {
    throw new CliError(`--result must be "allowed" or "denied"`);
  }
  return raw;
}

function bytesFlag(flags: Record<string, string | true | undefined>): number | undefined {
  const raw = optionalFlag(flags, "bytes");
  if (raw === undefined) return undefined;
  const value = Number.parseInt(raw, 10);
  if (!Number.isInteger(value) || value < 0) {
    throw new CliError("--bytes must be a non-negative integer");
  }
  return value;
}

async function runAppend(flags: Record<string, string | true | undefined>): Promise<number> {
  const file = requiredFlag(flags, "file");
  const result = resultFlag(flags);
  const event: Record<string, unknown> = {
    actor: requiredFlag(flags, "actor"),
    action: actionFlag(flags),
    bucket: requiredFlag(flags, "bucket"),
    result,
    at: optionalFlag(flags, "at") ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  };
  const key = optionalFlag(flags, "key");
  if (key !== undefined) event.key = key;
  const reason = optionalFlag(flags, "reason");
  if (reason !== undefined) event.reason = reason;
  const sourceIp = optionalFlag(flags, "source-ip");
  if (sourceIp !== undefined) event.sourceIp = sourceIp;
  const bytes = bytesFlag(flags);
  if (bytes !== undefined) event.bytes = bytes;

  const store = new AuditLogStore(file);
  const verdict = store.verify();
  if (!verdict.valid) {
    console.error(`refusing to extend a broken chain: ${verdict.breaks.length} break(s) — run "sal verify --file ${file}"`);
    return 4;
  }
  const entry = store.append(event);
  console.log(`appended seq ${entry.seq} hash ${entry.hash.slice(0, 12)}… (${store.length} total)`);
  return 0;
}

async function runQuery(flags: Record<string, string | true | undefined>): Promise<number> {
  const file = requiredFlag(flags, "file");
  const store = new AuditLogStore(file);
  const action = optionalFlag(flags, "action");
  if (action !== undefined && !isAuditAction(action)) {
    throw new CliError(`unknown action "${action}"`);
  }
  const result = optionalFlag(flags, "result");
  if (result !== undefined && !isAuditResult(result)) {
    throw new CliError('--result must be "allowed" or "denied"');
  }
  const result2 = queryEntries(store.all(), {
    actor: optionalFlag(flags, "actor"),
    action: action as AuditAction | undefined,
    bucket: optionalFlag(flags, "bucket"),
    keyPrefix: optionalFlag(flags, "key-prefix"),
    result: result as AuditResult | undefined,
    since: optionalFlag(flags, "since"),
    until: optionalFlag(flags, "until"),
    limit: parseCliInt(flags, "limit"),
    offset: parseCliInt(flags, "offset"),
  });
  if (flags.json === true) {
    printJson(result2);
    return 0;
  }
  const lines = [
    `matched ${result2.total} of ${store.length} entries (showing ${result2.entries.length} at offset ${result2.offset})`,
  ];
  for (const entry of result2.entries) {
    const ev = entry.event;
    lines.push(
      `#${entry.seq} ${ev.at} ${ev.actor} ${ev.action} ${ev.bucket}${ev.key ? `/${ev.key}` : ""} ${ev.result}${ev.reason ? ` (${ev.reason})` : ""}`,
    );
  }
  console.log(lines.join("\n"));
  return 0;
}

async function runVerify(flags: Record<string, string | true | undefined>): Promise<number> {
  const file = requiredFlag(flags, "file");
  const store = new AuditLogStore(file);
  const verdict = verifyChain(store.all());
  if (verdict.valid) {
    console.log(`OK: ${store.length} entries, hash chain intact`);
    return 0;
  }
  console.log(`FAIL: ${verdict.breaks.length} break(s) detected`);
  for (const brk of verdict.breaks) {
    console.log(`  seq ${brk.seq}: ${brk.reason}`);
  }
  return 4;
}

async function runReport(flags: Record<string, string | true | undefined>): Promise<number> {
  const file = requiredFlag(flags, "file");
  const store = new AuditLogStore(file);
  const generatedAt = optionalFlag(flags, "generated-at") ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const report = buildReport(store.all(), generatedAt);
  console.log(renderReport(report));
  return verdictIfBroken(store);
}

function verdictIfBroken(store: AuditLogStore): number {
  return store.verify().valid ? 0 : 4;
}

async function runServe(flags: Record<string, string | true | undefined>): Promise<number> {
  const file = requiredFlag(flags, "file");
  const token = requiredFlag(flags, "token");
  const port = parseCliInt(flags, "port") ?? 8080;
  const running = await startServer({ port, token, file });
  console.log(`s3-audit-log serving on http://127.0.0.1:${running.port}`);
  console.log("routes: GET /health /stats /verify /query /report, POST /events (bearer auth)");
  return new Promise<never>(() => undefined);
}

export async function runCli(argv: readonly string[]): Promise<number> {
  if (argv[0] === "--help" || argv[0] === "-h") {
    console.log(USAGE);
    return 0;
  }
  if (argv.length === 0) {
    console.error(USAGE);
    return 2;
  }
  const [command, ...rest] = argv;
  if (command === "demo") {
    runDemo();
    return 0;
  }
  const { flags } = parseArgs(rest);
  try {
    if (command === "append") return await runAppend(flags);
    if (command === "query") return await runQuery(flags);
    if (command === "verify") return await runVerify(flags);
    if (command === "report") return await runReport(flags);
    if (command === "serve") return await runServe(flags);
    if (command === undefined) {
      console.error(USAGE);
      return 2;
    }
    throw new CliError(`unknown command "${command}"; run "sal" for usage`);
  } catch (error) {
    if (error instanceof CliError || error instanceof QueryError) {
      console.error(`usage error: ${error.message}`);
      return 2;
    }
    if (error instanceof AuditEventError) {
      console.error(`invalid event: ${error.message}`);
      return 3;
    }
    if (error instanceof SalError) {
      console.error(`data error (${error.code}): ${error.message}`);
      return 3;
    }
    console.error(`error: ${(error as Error).message}`);
    return 1;
  }
}
