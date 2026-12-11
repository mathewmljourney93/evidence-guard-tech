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
