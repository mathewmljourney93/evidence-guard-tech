# Enterprise proof pack

These are observed local results from the synthetic EvidenceGuard workspace, using actual
PostgreSQL 17/pgvector, FastAPI, durable workers, Chromium, pg_dump and pg_restore. They are
not native Microsoft service runs or certification evidence. No paid model was called.

| Proof | Expected | Observed artifact |
|---|---|---|
| Expired control | Actual export denied until independent bounded exception | `browser.json`: 409 then allowed export checkpoint |
| Privacy lifecycle | Hold blocks erasure; release allows linked content/vector deletion | Three objects removed, zero linked vectors; browser screenshots |
| Temporary access | Case-bound read allowed after approval, denied after revocation | `browser.json`: 200 then 403 |
| AI release | Unsafe fixture fails; passing candidate activates independently | Frozen reports inspected in GUI; actual active release ID in `browser.json` |
| Recovery | Actual encrypted archive restores, journal replays and hashes match | `recovery.json`: matching expected/observed manifest hashes |
| Audit | Downloaded pack verifies with separately supplied public key | `signed-audit-pack.json`, `audit-verification-key.pub` and verifier result |
| Original inventory | Delay changes quantity and old approval cannot export | Original browser walkthrough, 19 checkpoints; existing inventory proof pack retained |

`browser.json` contains the named connected checkpoints and the current run's release ID,
pack digest and key fingerprint. `recovery.json` carries actual backup/restored timestamps,
manifest hashes, replayed marker count and elapsed restore time. Timing reflects this small
local fixture, not an availability or recovery-time promise. The checked-in public key is a
sample verification key; private keys, encrypted dumps and sessions are excluded.

Screenshots in [the enterprise gallery](../../enterprise/screenshots/) come from the connected
browser acceptance. Run it again using [the runbook](../../enterprise/runbook.md) to create a new
workspace-specific pack. A new key/run produces different IDs and signatures by design.

Additional PostgreSQL tests cover case expiry/group scope, stale review snapshots, baseline
reactivation, non-owner runtime privileges, mid-publication authority revocation, real worker
process crash/reclaim, interrupted erasure reconciliation, marker downgrade rejection,
restore/erasure coordination and full-database multi-tenant erasure replay. These tests generate
independent disposable fixtures rather than reusing this browser database.

Verify the sample without any database:

```text
uv run --locked python -m evidenceguard_api.enterprise_admin verify --pack docs/proofs/enterprise/signed-audit-pack.json --public-key docs/proofs/enterprise/audit-verification-key.pub
```

The signature binds the whole supplied snapshot; event chains and approval/revision references
are checked independently. Signer identity needs a separately trusted key channel for real use.

## Verification receipt

The frozen implementation passed **6,690 tests** in two partitions: 6,181 database-independent
and 509 real PostgreSQL integration tests. The focused enterprise suite passed 22 tests; these
are included in the total. Both connected browser walkthroughs passed (25 enterprise and
19 original inventory checkpoints), with no page errors. Formatting, lint, strict type checking
(268 source files), installed-wheel assets and the locked dependency advisory check passed.
Both independent reviews returned `VERDICT: ready`.

`verification.json` binds the result to the implementation commit; `code-manifest.json` pins
the code, tests and infrastructure bytes. `vendor-mutation-controls.json` records successful
baseline/restored controls and all four caught mutations. These are local receipts; the branch
uses the normal GitHub pull-request checks when submitted. No cloud deployment was performed.
