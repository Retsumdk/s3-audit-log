// Checked-in constant: the deterministic demo output. demo.ts diff-enforces against this.
export const DEMO_OUTPUT = [
"s3-audit-log demo",
"=================",
"In-memory chain: 20 entries",
"Integrity: VALID (0 breaks)",
"Actions: CopyObject=1 DeleteObject=2 GetObject=5 HeadObject=2 ListObjects=2 PutObject=8",
"Results: allowed=14 denied=6",
"Top actors: alice=6, ghost=6, bob=5, ci-deployer=3",
"Sample query (actor=ghost, result=denied): 4 entries",
"Anomalies (3):",
"- [seq 7] denied-write-burst: actor ghost was denied 3 PutObject calls within 60s",
"- [seq 15] off-hours-delete: ci-deployer deleted backups/db.sql.old at 03:15 UTC",
"- [seq 16] sensitive-delete: ghost deleted sensitive key private-vault/private/keys/master.pem",
"Compliance report: 42 lines"
].join("\n");
