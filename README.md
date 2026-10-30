# s3-audit-log

Tamper-proof audit log for object-storage activity: every record is chained
into an append-only SHA-256 hash chain, so any edit, deletion, or reordering of
history is mathematically detectable — plus a query API and a compliance report
generator on top.

## The problem

Object-storage audit trails (who touched which bucket, when, and whether they
were allowed to) are usually stored in mutable systems: a database row can be
updated, a log line can be rewritten, a record can quietly disappear. When the
audit trail itself is editable, it proves nothing — during an incident review
you cannot distinguish "nobody touched this bucket" from "someone touched the
log that says nobody touched this bucket". Compliance frameworks (SOC 2, HIPAA,
PCI-DSS) require exactly this: evidence that logs were not altered.

## The solution

`s3-audit-log` treats the audit trail as an append-only hash chain:

- Each entry records `prevHash` (the hash of the entry before it) and `hash`
  (the SHA-256 of its own content plus `prevHash`). Changing any historical
  event changes its hash, which breaks the link from that entry to the end of
  the chain — and `sal verify` pinpoints exactly which sequence numbers broke.
- Storage is a plain JSONL file: one JSON entry per line, appended and never
  rewritten. No database, no server, no lock-in; the whole trail is
  `cat`-able and greppable.
- A zero-dependency HTTP service exposes append (bearer-authenticated), query,
  integrity verification, and a rendered compliance report.
- A compliance pass flags the patterns humans actually ask about: denied write
  bursts, deletes outside business hours, and deletes of sensitive keys.

Alternatives trade something away: CloudTrail gives you tamper-evidence but
couples you to AWS and its pricing; general ledger databases are heavy
infrastructure for one file's worth of activity; raw log files have no
integrity guarantees at all. This repo is the middle path: a real hash chain
with no dependencies beyond the Node standard library.

## How it works

```
event ──▶ validate ──▶ hash(seq, prevHash, event) ──▶ append JSONL line
                                                            │
verify ◀── recompute every hash + check every link ◀────────┘
```

1. **Validation** — every event is checked before it can enter the chain:
   known S3-style action (`PutObject`, `GetObject`, `DeleteObject`,
   `ListObjects`, `CopyObject`, `HeadObject`), an `allowed`/`denied` result,
   and denied events must carry a `reason`.
2. **Hashing** — `hash = SHA256(canonicalJson({ seq, prevHash, event }))`.
   Canonical JSON sorts object keys recursively, so the same event always
   produces the same hash regardless of property insertion order.
3. **Storage** — entries are appended as single-line JSON to a JSONL file.
   A new store instance rehydrates from disk and continues the chain from the
   last hash, so restarts never fork the history.
4. **Verification** — recomputes every hash and checks every `prevHash` link
   and sequence number, reporting the exact `seq` and reason for each break.
5. **Compliance** — aggregates the verified trail into a report: per-action
   allowed/denied counts, top actors and buckets, deleted keys, and anomalies.

Anomaly detection is deterministic and local: three or more denied
`PutObject` calls by one actor inside a 60-second window (`denied-write-burst`),
an allowed `DeleteObject` outside 08:00–18:00 UTC (`off-hours-delete`), or an
allowed delete under `private/`, `secrets/`, or `keys/` (`sensitive-delete`).

## Getting started

Requires Node 18+ or Bun.

```bash
git clone https://github.com/Retsumdk/s3-audit-log.git
cd s3-audit-log
bun install
bun test          # 55 tests
bun run demo      # deterministic demo run
```

Or install straight from GitHub (npm runs `prepare` to build):

```bash
npm install github:Retsumdk/s3-audit-log
```

(Bun users: `bun add github:Retsumdk/s3-audit-log` then `bun pm trust s3-audit-log`,
since Bun blocks git-dependency lifecycle scripts by default.)

## CLI

The package installs a `sal` binary (also runnable via `bun run src/cli-main.ts`).

```bash
# append (at defaults to now; result defaults to allowed)
sal append --file audit.jsonl --actor alice --action PutObject \
  --bucket media-prod --key images/logo.png --bytes 20480 \
  --source-ip 10.0.4.1 --at 2026-10-29T10:00:00Z

# a denied event requires a reason
sal append --file audit.jsonl --actor bob --action PutObject --bucket media-prod \
  --result denied --reason "policy: encryption required"

# query: filters combine with AND
sal query --file audit.jsonl --actor alice --result denied --since 2026-10-29T00:00:00Z
sal query --file audit.jsonl --key-prefix private/ --json

# verify the hash chain (exit 0 clean, exit 4 tampered, exit 3 corrupt file)
sal verify --file audit.jsonl

# render a markdown compliance report
sal report --file audit.jsonl --generated-at 2026-10-30T00:00:00Z

# serve the HTTP API (mutations require the bearer token)
sal serve --file audit.jsonl --port 8080 --token "$AUDIT_TOKEN"
```

Example verify output on a tampered file:

```
FAIL: 1 break(s) detected
  seq 0: hash mismatch: entry content was altered
```

## HTTP API

| Route | Auth | Description |
| --- | --- | --- |
| `GET /health` | none | liveness: `{"ok":true}` |
| `GET /stats` | none | entry count + current integrity verdict |
| `GET /verify` | none | full chain verification with break details |
| `GET /query?actor=&action=&bucket=&keyPrefix=&result=&since=&until=&limit=&offset=` | none | paginated query |
| `GET /report` | none | rendered markdown compliance report |
| `POST /events` | bearer | append one event to the chain |

```bash
export AUDIT_TOKEN=$(openssl rand -hex 32)
sal serve --file audit.jsonl --port 8080 --token "$AUDIT_TOKEN" &

curl -s http://127.0.0.1:8080/health
# {"ok":true}

curl -s -X POST http://127.0.0.1:8080/events \
  -H "authorization: Bearer $AUDIT_TOKEN" -H "content-type: application/json" \
  -d '{"actor":"alice","action":"PutObject","bucket":"media-prod","key":"a.png","result":"allowed","at":"2026-10-29T10:00:00Z"}'
# {"entry":{"seq":0,"prevHash":"000...0","hash":"8f2a...","event":{...}}}

curl -s "http://127.0.0.1:8080/query?actor=alice&result=denied"
```

Unauthenticated appends get `401`; malformed events get `400` with the
validation reason.

## Library use

```ts
import { AuditLogStore, queryEntries, buildReport, renderReport } from "s3-audit-log";

const store = new AuditLogStore("./audit.jsonl");
store.append({
  actor: "alice",
  action: "PutObject",
  bucket: "media-prod",
  key: "images/logo.png",
  result: "allowed",
  at: "2026-10-29T10:00:00Z",
  bytes: 20480,
});

const denied = queryEntries(store.all(), { result: "denied", actor: "bob" });
console.log(denied.total); // number of denied events by bob

const report = buildReport(store.all(), new Date().toISOString());
process.stdout.write(renderReport(report));
```

Every append returns the sealed `ChainEntry` (`seq`, `prevHash`, `hash`,
`event`). `store.verify()` returns `{ valid, breaks }`; validation failures
throw `AuditEventError`, corrupt files throw `SalError` with code
`STORE_CORRUPT`.

## Demonstration

```bash
bun run demo
```

```
s3-audit-log demo
=================
In-memory chain: 20 entries
Integrity: VALID (0 breaks)
Actions: CopyObject=1 DeleteObject=2 GetObject=5 HeadObject=2 ListObjects=2 PutObject=8
Results: allowed=14 denied=6
Top actors: alice=6, ghost=6, bob=5, ci-deployer=3
Sample query (actor=ghost, result=denied): 4 entries
Anomalies (3):
- [seq 7] denied-write-burst: actor ghost was denied 3 PutObject calls within 60s
- [seq 15] off-hours-delete: ci-deployer deleted backups/db.sql.old at 03:15 UTC
- [seq 16] sensitive-delete: ghost deleted sensitive key private-vault/private/keys/master.pem
Compliance report: 42 lines
```

This output is byte-identical on every machine and run, and CI enforces it
against a checked-in constant (`src/demo-output.ts`), so the demo doubles as a
determinism test.

## Scope

- Single-process appends (the file is the coordination point); readers can
  verify any time with `sal verify`.
- Chain integrity is tamper-*evidence*, not tamper-*prevention*: an attacker
  with write access to the file can recompute a whole consistent chain. Pair
  the file with append-only object storage or off-host anchoring (e.g. publish
  the tail hash periodically) when the threat model includes log administrators.
- Anomaly rules are intentionally simple and deterministic; they are a
  starting point, not a SIEM.

## Development

```bash
bun install
bun test          # bun test runner
npx tsc --noEmit  # strict typecheck (noUncheckedIndexedAccess)
npm run build     # emits dist/
```

## License

MIT — see [LICENSE](LICENSE).
