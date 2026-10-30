import { canonicalize, sha256Hex } from "./canonical.js";
import { type AuditEvent, type ChainEntry } from "./types.js";

export const GENESIS_HASH = "0".repeat(64);

export function computeHash(seq: number, prevHash: string, event: AuditEvent): string {
  return sha256Hex(canonicalize({ event, prevHash, seq }));
}

export function createEntry(event: AuditEvent, seq: number, prevHash: string): ChainEntry {
  return { seq, prevHash, hash: computeHash(seq, prevHash, event), event };
}

export interface ChainBreak {
  seq: number;
  reason: string;
}

export interface ChainVerdict {
  valid: boolean;
  breaks: ChainBreak[];
}

export function verifyChain(entries: readonly ChainEntry[]): ChainVerdict {
  const breaks: ChainBreak[] = [];
  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 0;
  for (const entry of entries) {
    if (entry.seq !== expectedSeq) {
      breaks.push({ seq: entry.seq, reason: `sequence gap: expected ${expectedSeq}, found ${entry.seq}` });
    }
    if (entry.prevHash !== expectedPrev) {
      breaks.push({ seq: entry.seq, reason: "broken link: prevHash does not match the previous entry hash" });
    }
    if (entry.hash !== computeHash(entry.seq, entry.prevHash, entry.event)) {
      breaks.push({ seq: entry.seq, reason: "hash mismatch: entry content was altered" });
    }
    expectedPrev = entry.hash;
    expectedSeq = entry.seq + 1;
  }
  return { valid: breaks.length === 0, breaks };
}
