# Rerun, investigate, revoke and tear down

## Local concept, no account required

From the repository root, Python 3.12 and uv:

```bash
uv sync --locked
uv run --locked python -m evidenceguard_worker.inventory_demo
uv run --locked pytest tests/test_inventory_concept.py
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy
```

No remote requests, model keys, database or purchases are used by the inventory demo. Run from
source: its synthetic fixtures live in the repository. The original vendor-risk commands and
API remain unchanged; its database tests require the existing disposable PostgreSQL setup.

## Before any Microsoft trial run

Nothing exists in the user's tenant yet. Trial-only preference is not permission to provision.
Confirm account eligibility, accept terms as the account owner, and obtain approval before
creating resources or publishing repository changes. Do not paste credentials into chat, code,
AI tools, notebook output or logs. Do not activate pay-as-you-go as a workaround.

Record non-secret tenant ID, home region, selected trial capacity region, workspace ID, expiry,
available workloads and trial status. Verify the region picker and tenant settings in the real
account: public docs cannot establish tenant eligibility. Trial duration/availability may vary.
No paid capacity, standalone Purview account or Azure OpenAI deployment is needed for the local
concept. A Fabric trial does not automatically provide Cosmos or Azure OpenAI credit/quota.

Current official references checked 2026-12-11 (recheck before provisioning):

- [Fabric trial eligibility and expiry](https://learn.microsoft.com/en-us/fabric/fundamentals/fabric-trial).
- [Fabric workload regions](https://learn.microsoft.com/en-us/fabric/admin/region-availability).
- [Fabric pricing](https://azure.microsoft.com/en-us/pricing/details/microsoft-fabric/): region,
  currency, offer, storage and capacity determine cost; public page does not supply a universal quote.
- [Purview guidance](https://learn.microsoft.com/en-us/purview/data-governance-purview-portal): new
  data governance accounts can no longer be created; governance is being consolidated into Fabric.
  Purview security/compliance capabilities are distinct and are not generally being retired.
- [Fabric lineage](https://learn.microsoft.com/en-us/fabric/governance/lineage) and
  [Purview scan limits](https://learn.microsoft.com/en-us/purview/register-scan-fabric-tenant): item
  relationships are not proof of automatic row/column lineage. Record only observed links.
- [Gremlin Service Connector authentication](https://learn.microsoft.com/en-us/azure/service-connector/how-to-integrate-cosmos-gremlin):
  the managed identity retrieves a connection string; do not claim native Entra Gremlin data-plane auth.
- [Fabric MLflow](https://learn.microsoft.com/en-us/fabric/data-science/mlflow-3-overview).
- [Spark runtime migration](https://learn.microsoft.com/en-us/fabric/data-engineering/runtime-2-0-migration-guide):
  Runtime 2.0 uses Python 3.13; the application wheel requires 3.12. Do not relax the application
  requirement or install the full wheel into an incompatible Spark runtime merely for the demo.

Cost gate: no resources created, no live run, spend £0 in this session. Future estimate must list
trial capacity days remaining, OneLake retention, Cosmos RU/s/storage/network, Azure OpenAI token
quota/rate/region and any Key Vault/private endpoint/PostgreSQL charges, then obtain approval.
Budget alerts are notifications, not a hard spend stop. Under a strict no-charge constraint, keep
Cosmos/OpenAI design-only if no verified eligible credit or trial is available.

## Prepared first Fabric slice (unexecuted)

1. After approval, create a dedicated synthetic workspace on an eligible trial capacity and
   one lakehouse. No public sharing. A setup user may be Contributor; planners must not inherit
   Contributor/Member access to the raw/validated lakehouse or the whole graph. Restrict
   MLflow experiments/artifacts and curated candidate tables to workload/reviewer identities too:
   they contain complete handoffs, restricted graph metadata and frozen source manifests.
2. Import `infra/fabric/inventory-trial.ipynb` as a Spark notebook; attach that lakehouse.
   Verify the actual Python/Pydantic/Delta/MLflow versions. The notebook imports only pure
   domain source: copy `packages/domain/evidenceguard_domain/` to
   `Files/inventory/code/evidenceguard_domain/`. It does not install the application wheel.
   Check source digests against the reviewed git commit. Runtime compatibility is unverified.
3. Upload the four synthetic input files from `fixtures/inventory/` to
   `Files/inventory/input/`. The NDJSON includes a bad negative-units row. No real data.
4. Create a Data Factory pipeline with one Notebook activity. Mark/import its parameter cell.
   Set `pipeline_run_id` to dynamic expression `@pipeline().RunId`; set `batch_id=batch-001`,
   `source_name=sales-batch.ndjson`, `lead_days=7`, `authority_version=candidate-v1`.
   Use the documented [Notebook activity](https://learn.microsoft.com/en-us/fabric/data-factory/notebook-activity).
   Run serially: this prototype is not a concurrent multi-writer ingestion service.
5. Observe the real run ID/status in Monitor. Check `inventory_raw_runs`,
   `inventory_quarantine`, `inventory_validated`, `inventory_curated_candidates` and raw
   digest-addressed files. Expect 71 facts and one bad row; duplicate raw run audit rows on
   retries are allowed, duplicate authoritative facts are not. Record Delta versions as well
   as explicit source IDs; observe native catalog lineage and screenshot only what exists.
6. Replay the batch: expect the same 71 facts. Run correction.ndjson under a new batch ID;
   expect 71 facts with sale-000 version 2 and six units. Supply a conflicting same version:
   expect failure and no change to validated facts. Raw/quarantine writes may exist for a failed
   run; only a final successful candidate is eligible for handoff. No automatic promotion exists.
7. Rerun with lead_days=14 and candidate-v2. Capture actual pipeline/MLflow IDs, cutoff,
   dataset hash, predictions and candidate digest. MLflow tracks runs/artifacts in this prepared
   notebook; model registration/version and dataset lineage still need native execution/review.
8. Inspect the candidate payload as a reviewer and validate it with
   `Recommendation.model_validate_json(...)` in the app's Python 3.12 environment. This is a
   manual contract check, not an implemented import endpoint or PostgreSQL inventory review.
   Commit only a sanitised proof record after approval to push. No secrets or restricted payload.

The notebook uses a local dependency traversal even when running in Fabric. `proof=fabric`
labels the analytical producer only; `graph_run_id=local-traversal-...` must remain a local graph
proof. Spark/Delta operations commit per table, not as one transaction. Stop the pipeline on any
failure; never infer a successful handoff from the mere existence of raw/validated rows.

## Remaining Azure and app acceptance

Cosmos: Supplier, Component, SKU, Site vertices with type labels and source IDs. Use a single
synthetic tenant partition for the tiny fixture and store edge source IDs. After cost/access
approval, insert fixture idempotently; run a parameter-bound traversal equivalent to:

```groovy
g.V().hasLabel('Supplier').has('id',supplierId).as('supplier')
 .outE('supplies').as('supply').inV().hasLabel('Component').as('component')
 .outE('used_by').as('usage').inV().hasLabel('SKU').as('sku')
 .outE('stocked_at').as('stock').inV().hasLabel('Site').as('site')
 .path()
```

This traversal is design-only, not a deployed query. Capture expected SUP-A/COMP-A/SKU-A/SITE-A,
absence of SKU-B/SITE-B, source edge IDs, request ID and RU charge. Use a server-held least
privilege credential/secret reference where supported; do not grant planner graph account keys.

Entra and app integration: validate JWT signature, allowed issuer, audience, expiry and tenant;
map immutable object ID to server-owned duties/current grants. Planner reads public projections,
steward fetches specifically granted sources, approver must differ from author. Use three
non-admin test identities. Test revoked grants again at read/model/export boundaries. Azure
OpenAI must use only authorised projected evidence through the existing shared call boundary,
strict output schema, numeric recheck and unchanged document-quote verifier. No live adapter yet.

PostgreSQL: add tenant-bound inventory revisions/decisions/audit with migrations and triggers;
use existing fenced worker transactions and exact-review/version comparison. A failed producer
run cannot supersede the current authority. Export must use a serialised release protocol:
source authority version must be current at conditional release, or export fails closed. A cached
30-second observation in the local demo does not solve a remote source-change race. Until the
conditional authority/export design is implemented, no platform export path should be enabled.

## Investigate, revoke, recover, tear down

Local: rerun tests, compare raw/dataset/revision digests to the proof pack, inspect quarantine
ordinals against synthetic raw bytes and rerun only downstream stages. Never edit an old approval.
A denied or expired freshness check requires refreshed authoritative facts and a new approval.

Platform (planned): pause pipeline scheduling before investigating a failed run; compare Monitor,
Delta versions and MLflow artifact hashes. Revoke app/source grants and workload credential
access; prove a non-admin request is denied immediately. Preserve audit metadata and validate a
restore in a disposable environment. Backup restoration and native permission revocation have
not been performed by this concept.

After authorised trial: export sanitised proof, remove schedules and notebook jobs, delete only
the dedicated synthetic workspace/items and any approved dedicated Azure resources, revoke app
registrations/grants/credentials, verify resource inventory and final cost/retention. Do not delete
shared tenant capacity or unrelated resources. Trial expiry is not a backup strategy.
