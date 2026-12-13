# Run, investigate, recover and remove

## Start the free workspace

Use the existing [inventory setup](../inventory/runbook.md) to install Python 3.12, uv and connect
to PostgreSQL 17 with pgvector. A local PostgreSQL installation works without Docker. Reuse the
same configured `EG_DATABASE_URL`; do not paste credentials into chat or commit them.

From the repository root in PowerShell or Bash:

```text
uv sync --locked
uv run --locked python infra/dev/run_inventory.py --enterprise --init
```

Open <http://127.0.0.1:8000>. The launcher migrates and seeds synthetic enterprise records,
creates local signing/backup keys and starts the existing API and worker. Existing inventory
records are retained. Stop with Ctrl+C. Restart with the same command omitting `--init`.
Keep `--enterprise` on restarts. No Azure account, paid service or downloaded dataset is needed.

The keys and external journal are created under ignored `.local/` paths for this single-machine
review. Keep them across restarts and back them up separately from PostgreSQL. On Windows,
restrict the directory with your account's filesystem permissions; POSIX creation uses mode 0600.
Do not delete journal/checkpoint directories to clear an error.

| Environment variable | Default / purpose |
|---|---|
| `EG_ENTERPRISE_SIGNING_KEY` | `.local/enterprise-signing-key.pem`; Ed25519 private key |
| `EG_ENTERPRISE_VERIFY_KEY` | `.local/enterprise-audit.pub`; separately trusted public key |
| `EG_ENTERPRISE_BACKUP_KEY` | `.local/enterprise-backup.key`; 32-byte AES key |
| `EG_PRIVACY_LEDGER_DIR` | `.local/privacy-ledger`; signed erasure intents |
| `EG_PRIVACY_CHECKPOINT_DIR` | `.local/privacy-checkpoints`; separate signed journal catalogues |
| `EG_POSTGRES_BIN` | Optional PostgreSQL 17 `bin` directory for pg_dump/pg_restore |
| `EG_RESTORE_DATABASE_URL` | Empty, different same-server database ending `_restore_test` |

Use separate operator and runtime connections when reviewing least privilege. Apply
`infra/inventory/runtime-grants.sql` and the existing identity guards as instructed in the
inventory runbook, then `infra/enterprise/runtime-grants.sql` as the migration owner.
`EG_DATABASE_ADMIN_URL` lets the launcher initialise with an administrative connection while
`EG_DATABASE_URL` remains the runtime identity. Do not use the runtime identity for backup
attestation. An existing Entra sign-in can be combined with `--entra --enterprise`; duties still
come from server-side grants. The optional group mapping column is metadata, not a directory
synchronisation or SCIM service.

## Demonstrate the five sections

1. As Sam (Steward), inspect a control artifact, mark evidence unavailable and request a
   bounded exception. As Jordan (Approver), approve the inventory decision and try export:
   it is blocked until the exception is approved. A new policy revision invalidates it.
2. As Sam, place a hold on a synthetic contact and request erasure. Completion is blocked.
   Jordan releases the hold; Sam completes erasure. Search no longer returns the linked text;
   document, search/vector and derived counts drop to zero. Retention sweep creates requests,
   rather than bypassing holds or silently deleting data.
3. As Alex (Planner), request a case's restricted supplier record. Jordan approves. Alex can
   read that exact case; another case remains denied. Review/revoke the access, then retry.
   Principal revocation also terminates active sessions. Restore baseline access explicitly
   and sign in again; old temporary permissions stay revoked.
4. As Sam, create an `unsafe-test-fixture` release and inspect its failing numeric check.
   Evaluate `strict-template-v2`, then switch to Jordan to approve and activate it. The next
   recomputation uses the approved template. `leaky-test-fixture` demonstrates input-projection
   failure; neither failing fixture can activate.
5. Open a backup incident as Sam, run the drill below as operator, attach its receipt in
   Operations, then close it as Jordan. Closure requires the right receipt type, a successful
   run completed after the incident opened and a different authorised closer.

## Recovery drill

Install PostgreSQL 17 client tools, matching the server major version. They are included in a
normal Windows PostgreSQL installation. Set `EG_POSTGRES_BIN` if they are not on PATH, for example
`C:\Program Files\PostgreSQL\17\bin`. Create an empty disposable database such as
`evidenceguard_restore_test` on the same server using pgAdmin or your normal database tool.
Set `EG_RESTORE_DATABASE_URL` privately in your terminal, using the same URL format as the source.
Run with the operator connection in `EG_DATABASE_URL`:

```text
uv run --locked python -m evidenceguard_worker.enterprise_ops drill --output .local/recovery-drill.egbackup
```

Use a fresh output filename and empty target on each run. The command encrypts an actual
pg_dump, restores it, verifies all enterprise tenant journals, replays committed erasures and
compares manifests. It temporarily holds source tenant coordinator locks so erasure and policy
changes wait until receipt creation. Run it in a quiet review window; after the receipt, later
erasures must be replayed before any later promotion. It writes a receipt beside the backup and records an operator-only recovery
row in the source workspace. Copy its returned ID into Operations. The API/runtime identity
cannot manufacture this receipt. The fixture archive limit is 32 MiB and tool timeout is 90s;
this is a small-database exercise, not a large-estate backup service.

Only PostgreSQL restore currently has an operator receipt-producing CLI. Queue/dead-job and
access incident types accept their corresponding independently produced recovery evidence;
do not label a backup receipt as proof of worker or access recovery. The test suite separately
kills and reclaims a real worker process and verifies one published revision.

If an erasure interrupted between database commit and journal finalisation, resolve it against
the live source database before retrying restore:

```text
uv run --locked python -m evidenceguard_worker.enterprise_ops reconcile-ledger
```

Missing checkpoint or catalogued files require recovery of the authentic external files;
reconciliation does not bless an empty replacement. Preserve the source and failed isolated
restore target while investigating. Do not promote a failed or unchecked restore. Keep backup
retention and eventual destruction as operator policy; old archives still contain encrypted
pre-erasure bytes and must remain offline and access-controlled.

## Signed audit pack

Sam can download the signed pack from Controls & evidence. Verify it without a database:

```text
uv run --locked python -m evidenceguard_api.enterprise_admin verify --pack PATH_TO_PACK.json --public-key PATH_TO_TRUSTED_KEY.pub
```

Trust the verification key through a separate channel. The pack contains event/revision/control
hashes and approval references, not contact content or restricted source text. A wrong key,
changed signature, broken hash chain or approval pointing at a missing revision fails verification.

## Investigate and revoke

Operations reports a rolling 30-day job window: terminal success ratio and completion within
120 seconds against a 99% target; dead jobs and queued jobs older than five minutes raise alerts.
These are measured job objectives, not a service availability claim. Inspect the case generation,
job attempt and immutable audit IDs before retrying; never hand-edit an approved revision.
Access governance supports snapshot-bound review and immediate principal revocation. AI release
approval revocation prevents new publications; fix permissions or approve a current candidate.

For CI-equivalent checks, configure a disposable `EG_TEST_DATABASE_URL` ending `_test`, then:

```text
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy
```

Browser acceptance requires Playwright Chromium and a dedicated `EG_DATABASE_URL` ending
`_browser_test`; the script resets that database. Run
`uv run --locked playwright install chromium --only-shell`, then
`uv run --locked python infra/ci/enterprise_browser.py`. It creates real GUI screenshots,
a recovery receipt and a signed pack under `.local/` by default.

## Teardown

Stop the launcher. Using the operator identity, remove only the disposable restore/browser
and synthetic workspace databases you created. For a shared database, follow the original
inventory teardown instead of dropping it. After the demo is deliberately retired, remove its
ignored keys, journal/checkpoint directories and encrypted backup files together. Deleting those
trust anchors while retaining the database makes subsequent erasure/restore unsafe and fails
closed. No cloud resource is created by these commands.
