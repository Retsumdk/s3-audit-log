export {
  AUDIT_ACTIONS,
  SalError,
  validateEvent,
  type AuditAction,
  type AuditEvent,
  type AuditResult,
  type ChainEntry,
} from "./types.js";
export { computeHash, createEntry, GENESIS_HASH, verifyChain, type ChainBreak } from "./chain.js";
export { AuditLogStore } from "./store.js";
export {
  DEFAULT_LIMIT,
  MAX_LIMIT,
  queryEntries,
  summarize,
  type Summary,
  type QueryFilter,
  type QueryResult,
} from "./query.js";
export {
  buildReport,
  detectAnomalies,
  renderReport,
  SENSITIVE_PREFIXES,
  type Anomaly,
  type ComplianceReport,
} from "./compliance.js";
export { renderDemo, runDemo } from "./demo.js";
export { startServer, type RunningServer, type ServerOptions } from "./server.js";
