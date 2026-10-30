export const AUDIT_ACTIONS = [
  "PutObject",
  "GetObject",
  "DeleteObject",
  "ListObjects",
  "CopyObject",
  "HeadObject",
] as const;

export type AuditAction = (typeof AUDIT_ACTIONS)[number];
export type AuditResult = "allowed" | "denied";

export interface AuditEvent {
  actor: string;
  action: AuditAction;
  bucket: string;
  key?: string;
  result: AuditResult;
  reason?: string;
  sourceIp?: string;
  bytes?: number;
  at: string;
}

export interface ChainEntry {
  readonly seq: number;
  readonly prevHash: string;
  readonly hash: string;
  readonly event: AuditEvent;
}

export class AuditEventError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditEventError";
  }
}

export class SalError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "SalError";
    this.code = code;
  }
}

export function validateEvent(raw: unknown): AuditEvent {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new AuditEventError("event must be a JSON object");
  }
  const rec = raw as Record<string, unknown>;
  const actor = rec.actor;
  if (typeof actor !== "string" || actor.trim().length === 0) {
    throw new AuditEventError("actor must be a non-empty string");
  }
  const action = rec.action;
  if (typeof action !== "string" || !(AUDIT_ACTIONS as readonly string[]).includes(action)) {
    throw new AuditEventError(`unknown action: ${action}`);
  }
  const bucket = rec.bucket;
  if (typeof bucket !== "string" || bucket.trim().length === 0) {
    throw new AuditEventError("bucket must be a non-empty string");
  }
  const result = rec.result;
  if (result !== "allowed" && result !== "denied") {
    throw new AuditEventError('result must be "allowed" or "denied"');
  }
  if (result === "denied") {
    const reason = rec.reason;
    if (typeof reason !== "string" || reason.trim().length === 0) {
      throw new AuditEventError("denied events require a non-empty reason");
    }
  }
  const at = rec.at;
  if (typeof at !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(at) || Number.isNaN(Date.parse(at))) {
    throw new AuditEventError('at must be an ISO-8601 UTC timestamp like "2026-01-01T00:00:00Z"');
  }
  const event: AuditEvent = { actor, action: action as AuditAction, bucket, result, at };
  assignOptionalString(event, rec, "key");
  if (result === "denied") event.reason = typeof rec.reason === "string" ? rec.reason : String(rec.reason);
  assignOptionalString(event, rec, "sourceIp");
  if (rec.bytes !== undefined) {
    const bytes = rec.bytes;
    if (typeof bytes !== "number" || !Number.isInteger(bytes) || bytes < 0) {
      throw new AuditEventError("bytes must be a non-negative integer");
    }
    event.bytes = bytes;
  }
  return event;
}

function assignOptionalString(event: AuditEvent, rec: Record<string, unknown>, field: "key" | "sourceIp"): void {
  const value = rec[field];
  if (value === undefined) return;
  if (typeof value !== "string") {
    throw new AuditEventError(`${field} must be a string`);
  }
  event[field] = value;
}
