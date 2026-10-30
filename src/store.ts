import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { createEntry, verifyChain, GENESIS_HASH, type ChainVerdict } from "./chain.js";
import { SalError, validateEvent, type AuditEvent, type ChainEntry } from "./types.js";

export class AuditLogStore {
  private entries: ChainEntry[] = [];

  constructor(private readonly filePath: string) {
    this.load();
  }

  private load(): void {
    this.entries = [];
    if (!existsSync(this.filePath)) return;
    const lines = readFileSync(this.filePath, "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line === undefined || line.trim().length === 0) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        throw new SalError("STORE_CORRUPT", `${this.filePath}:${i + 1} is not valid JSON`);
      }
      if (!isEntryLike(parsed)) {
        throw new SalError("STORE_CORRUPT", `${this.filePath}:${i + 1} is not a chain entry`);
      }
      this.entries.push(parsed);
    }
  }

  get length(): number {
    return this.entries.length;
  }

  tailHash(): string {
    return this.entries.at(-1)?.hash ?? GENESIS_HASH;
  }

  all(): readonly ChainEntry[] {
    return this.entries;
  }

  append(raw: unknown): ChainEntry {
    const event = validateEvent(raw);
    const entry = createEntry(event, this.entries.length, this.tailHash());
    this.entries.push(entry);
    mkdirSync(dirname(this.filePath), { recursive: true });
    appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
    return entry;
  }

  verify(): ChainVerdict {
    return verifyChain(this.entries);
  }

  snapshot(): string {
    return this.entries.map((e) => JSON.stringify(e)).join("\n") + (this.entries.length > 0 ? "\n" : "");
  }
}

function isEntryLike(value: unknown): value is ChainEntry {
  if (typeof value !== "object" || value === null) return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.seq === "number" &&
    typeof rec.prevHash === "string" &&
    typeof rec.hash === "string" &&
    typeof rec.event === "object" &&
    rec.event !== null
  );
}
