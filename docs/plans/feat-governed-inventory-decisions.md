# Governed inventory decisions

Tier: critical. Base: freshly fetched origin/main a9eda7257fd0695a701ef5028d39d5525a4c98f7.
Scope owner: Mathew. Synthetic concept demonstrator; trial only; no tenant exists.
No provisioning, paid calls, deployment, publishing or push is authorised.

## Brief

One SKU at one site: sales and snapshots produce a reproducible reorder. A supplier delay
changes the lead-time horizon and affects known graph paths. A new recommendation invalidates
an old approval. Only a different authorised approver can release the exact new revision.
Nothing places a purchase order. Preserve vendor risk, its public API and quote verification.

## Reuse and gaps

Inspected README, architecture, threat model, original plan, ADRs 0007, 0016, 0019-0021,
0025, 0027-0028; worker review orchestration, retrieval/provenance contracts, role context,
report persistence and existing tests. Existing snapshot retrieval and document verification
remain unchanged. Reuse DomainModel and existing ActorContext/Role for trusted local callers.
Do not reinterpret a vendor-report hash as an inventory hash or send structured inventory
through a document quote verifier. Existing model contracts accept only verifier/analyst
outputs; Azure OpenAI requires a separately reviewed extension at that same call boundary.
No Catena Way or Claude Projects connector found; no local ICM scaffold was present.
Use this brief, proof checklist, ADR and handoff as the explicit bounded workspace context.

## Sequence and acceptance

1. Commit this plan and requirement-to-proof map before code.
2. Build a pure, versioned inventory handoff and strict numeric verifier; a synthetic ingestion
   fixture with raw/validated/quarantine semantics, stable event keys and correction versions;
   chronological baseline/candidate forecasts and typed dependency traversal.
3. Exercise access filtering and revision-specific approval/freshness in a local domain demo.
   This is not an API, PostgreSQL persistence, Fabric pipeline or real-identity proof.
4. Add runnable Fabric notebook source and documented manual pipeline setup; no deployments.
   Real first slice remains blocked: Data Factory run -> OneLake candidate -> app handoff.
5. Record observed local results, platform blockers, boundaries, risk/control/evidence matrix,
   trial setup/teardown and 90-second script. Include scoped portfolio wording.
6. Run full available tests, lint/types, independent architecture/data-quality and security
   reviews. Fix findings and re-review. Keep cloud proof blank until genuinely observed.

## Remaining platform integration

PostgreSQL-backed inventory review persistence and routes, fenced worker integration,
Azure OpenAI at the shared validated call boundary, Entra token verification/current grants,
Cosmos Gremlin execution and non-admin test identities are separate unfinished acceptance
items, not things the pure local demo proves. Do not add fake integrations to mark them done.

## Fixture boundary

Vendor-risk evaluation treats sample_data as a closed corpus. Inventory fixtures live under
fixtures/inventory; do not weaken or change the existing corpus allowlist.

## Risks and rollback

No new dependency or change to vendor-risk execution. Additive modules and docs can be removed
without touching existing data. An external freshness check has a race; a deployed exporter
must use an authoritative version lease/conditional release, not pretend a cached comparison
makes export atomic with Fabric. Unavailable/expired freshness must deny export.

Review required: independent reviewer and security reviewer (AGENTS.md). No merge or push.

## Follow-up bug and security audit (2026-12-12)

Mathew explicitly requested a bug-fix agent and security-audit agent. Reproduce confirmed defects,
fix reversible inventory issues with regression coverage, and re-review before local commit.
Do not push or provision. Additional ingestion acceptance: same-key/same-version conflicts in
an incoming batch must fail independent of ordering, and every removed conflicting raw row
must have a quarantine entry. Retain historical replay semantics and document where discarded
historical versions cannot be rechecked. Check current primary dependency advisories without
sending source payloads or secrets to external tools. Produce a source snapshot for local review.

Dependency follow-up: review current official upstream advisories and raise FastAPI and Pydantic
minimum/locked patch versions where warranted, in a separate local dependency commit. Keep
unrelated dependencies fixed where resolution permits. Run complete available regression checks,
OpenAPI/auth/upload tests and independent security re-review. Keep detailed security findings
private until the fix is merged, consistent with AGENTS.md; do not publish a finding report.

## Six-part application expansion (2026-12-12)

Mathew authorises all six priorities, a fuller connected GUI and synthetic datasets; the hard
constraint is zero spend. No push or paid provisioning is authorised. Continue on the existing
unpublished feature branch; remote main is unchanged. Native proofs still need an account.

Implementation order:
1. Add real PostgreSQL inventory schema, tenant-scoped state/revisions/grants/session/audit,
   idempotent imports and jobs, through a separate versioned inventory schema migration. Keep
   core Alembic head 0009 and vendor-risk contracts unchanged; inventory readiness checks its
   own schema version. Apply all DDL explicitly, never in a request.
2. Register source generation before computation; serialise updates and exports with the same
   authority row lock. Pending/failed/expired/unknown authority denies export. Immutable analytical
   manifests publish through this coordinator; do not claim discovery of unregistered remote edits.
3. Add opt-in inventory API/app factory, reused API-key dependency, server-owned current grants,
   signed Entra JWT verification and mapped identities. Isolate synthetic cookie sessions to an
   explicit local demo mode; no admin bypass. No secrets in browser JS or fixtures.
4. Add inventory job handler and optional registry wiring, preserving default vendor registry.
   Compute from synthetic frozen inputs, persist through the existing fenced job transaction.
5. Add authorised structured explanation boundary in agents, deterministic default, opt-in Azure
   OpenAI adapter; optional Cosmos Gremlin adapter and Fabric handoff import. No live calls or
   provisioning until account/free entitlement confirmed. Validate native receipts separately.
6. Build a substantial dependency-free HTML/CSS/JS workbench served by the inventory app:
   queue/search/filter, real forecast chart, decision detail, evidence, dependency graph,
   revisions, distinct-actor approval, guarded export, data-quality runs and audit trail.
   Generate synthetic catalogue/history. No fake Azure badges or dead primary buttons.
7. Run original PostgreSQL tests using disposable local PostgreSQL 17+pgvector where available,
   add meaningful integrated API/worker/race/access tests and browser interaction checks. Update
   CI dependency checks, setup/teardown/runbook/proof docs and portfolio wording. Independent
   architecture and security re-review required before claiming local verification.

Architecture trade-off: inventory-specific schema migration/version separates new operational
state from the existing vendor schema, avoiding any reinterpretation of its report contracts.
The shared PostgreSQL transaction remains the authority for accepted published inventory inputs.
Fabric is analytical source; an unobserved remote edit cannot honestly be called atomically
checked. Require a source manifest/registered generation, freshness deadline and fail-closed mode.

Free delivery: local PostgreSQL, synthetic data, deterministic providers and browser assets cost
nothing. Fabric trial / Cosmos free tier / Entra / Azure OpenAI eligibility and limits must be
verified on the actual account; no automatic pay-as-you-go fallback. Account setup may require
user sign-in. Keep remaining native verification gates explicit instead of calling mocks native.

## Documentation and GitHub submission (2026-12-12)

Mathew has reviewed the running workbench and authorises publishing this branch to the exact
existing GitHub repository and submitting it through a pull request. This supersedes the
prior no-push restriction; zero spend, no resource provisioning and no deployment still apply.

Update the repository entry point for both workflows, remove the obsolete no-frontend claim,
add Windows PowerShell and Docker-free PostgreSQL setup, and connect the shared architecture
and threat model to the inventory boundaries. Add an employer-oriented review guide and a
portfolio skills summary that distinguishes implemented adapters from platform execution.
Preserve existing API behavior and historical proof receipts. Documentation-only changes get
focused documentation/packaging checks and independent review. Publish without secrets,
create a critical-tier draft PR with exact local validation and review records, inspect CI and
comments, and leave it draft unless the existing merge conditions are satisfied.

## PR CI documentation correction (2026-12-12)

All six failing push/PR checks on e4a1303 report the same existing README evaluation-pointer
contract. The final documentation refresh added a duplicate link outside the canonical
Evaluation section. Remove that duplicate without changing the test or application code.
Reproduce the failure first, run the evaluation-report and documentation checks, then the
complete non-integration suite, lint and types. Independent reviewer checks the narrow delta.
Keep the PR draft pending the new remote CI run; distribute a fast-forward patch/bundle while
connected GitHub writes remain unavailable. No runtime/data/identity behavior changes.
