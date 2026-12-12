# Enterprise assurance expansion

Tier: critical. Base: origin/main c1cec09, the merged inventory workbench. Owner: Mathew.
Build all five agreed areas in the same repository with synthetic data and zero paid calls:
control assurance, privacy lifecycle, access governance, operating resilience and AI release assurance.
No deployment, provisioning or external contact. Existing vendor risk and default inventory
behavior remain supported. Publication follows the existing PR process; no direct main writes.

## Reuse and boundaries

Inspected AGENTS.md, merged README, inventory context/contracts/ADRs0030/0031, API identity,
source retrieval/export, migrations, shared durable worker and provider validation boundary.
Reuse PostgreSQL, current actor/grants, inventory source/authority locks, durable jobs, packaged
GUI, numeric model verification and existing API exceptions/headers. Keep core Alembic0009 and
inventory schema3. Use a separate enterprise schema and explicit opt-in launcher flag so old
apps/tests retain behavior. No new frontend framework or external service.

## Requirement to proof

| Area | Working outcome | Test/demo proof |
|---|---|---|
| Controls | Policy revisions, owners, evidence expiry, remediation and exact independent exceptions; gate inventory export | Expire supplier evidence; export blocked; distinct approver grants bounded exception; changed control/generation invalidates it |
| Privacy | Synthetic contact records with documents, search/vector fragments and derived records; retention, holds, erasure | Hold denies deletion; authorised erasure removes linked content/index/vector/derived rows; audit retains opaque IDs |
| Access | Group mappings, requests, independent approvals, time-limited evidence grants, reviews and principal revocation | Planner denied, requests restricted read, approver grants, expiry/review revoke prevents actual evidence retrieval; disabling terminates sessions |
| Operations | Measured queue/job SLIs, alerts, incidents, timeline, recovery actions and encrypted PostgreSQL backup/restore drill | Worker crash/retry preserves one revision; restore to disposable database matches history/digests; incident closure needs recovery evidence |
| AI assurance | Versioned provider/template configs, frozen adversarial suite, evaluated candidates and independent release gate | Numeric/citation/schema/privacy regressions fail release; good candidate approved by another actor; active config gates actual worker explanations |
| Audit | Authorised data-minimised pack signed with external Ed25519 key; independent verifier | Wrong key/tampered/missing evidence fails; public verifier needs no database; private fields absent |
| UI | Five enterprise sections in existing workbench | Browser exercises allowed/denied/stale transitions and captures real screens |

## Implementation sequence

1. Commit this brief, then domain contracts/policy, enterprise schema and repositories. Tenant
   coordinator row serialises policy/access/hold/release changes and protected operations.
2. Add opt-in enterprise routes to inventory factory and initialisation; no request-time DDL.
   All access is checked at API/storage boundary, including before privacy retrieval/model calls.
3. Integrate control gate at real export, temporary grants at real evidence loader, revocation
   with sessions, and evaluated release at actual worker provider boundary. Author cannot approve.
4. Extend same GUI with control/privacy/access/operations/AI pages and real mutations. Synthetic
   fixtures produce decisions and adversarial content, never live personal data or purchasing.
5. Add operational CLI for signed packs and encrypted pg_dump/pg_restore, explicit credentials
   from environment and guarded disposable restore targets. Key material stays outside git/DB.
6. Tests: domain, PostgreSQL/API/races/revocation, actual model boundary, worker crash/recovery,
   encrypted backup/restore and browser. Run original unit/integration/packaging/doc suites.
   Independent architecture and security reviews after implementation; fix and re-review.
7. Update architecture/runbook/control matrix/proof pack and employer guide. Native cloud
   adapters remain separately scoped; no claim that synthetic controls confer certification.

## Trade-offs

An explicit enterprise opt-in isolates migration/permission changes from established workflows.
Privacy content lives in a separately erasable plane; append-only audit contains opaque IDs,
never personal content or identifying hashes. Historical vendor document contracts remain intact.
Signed exports require a public key trusted outside the database; an embedded self-signed key
is not authenticity. Recovery drills use real PostgreSQL and disposable targets. Local model
mutation profiles are labelled test fixtures; no paid LLM is needed to prove release gates.

Recovery refinement: encrypted backups cover the full database. Verification and signed external
privacy-journal replay must cover every enterprise tenant. Journal completeness is anchored in
separately stored signed checkpoints, not inferred from files that happen to exist. Erasure
uses prepared/committed intent states; unresolved prepared intents fail restore closed and an
operator reconciles them against committed database state. A rolled-back intent must not erase
subsequently held data during restore. Runtime grants and actual non-owner tests are required.

CI refinement: add matching PostgreSQL 17 client setup to database jobs and increase only the
core integration timeout to 25 minutes. The existing workflow pin test explicitly removes these
two reviewed additions before checking the historical baseline hash; original checks stay pinned.
Recovery and publication use a consistent coordinator-before-grant lock order. Restore retains
live source coordinator locks until receipt creation; checkpoint records pin monotonic marker
revisions and terminal states, rejecting older authentic copies during reconciliation.
