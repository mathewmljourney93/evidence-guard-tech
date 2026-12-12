# Review EvidenceGuard

EvidenceGuard demonstrates how an analytical recommendation becomes a governed decision:
traceable inputs, deterministic calculation, authorised evidence, independent approval and
an auditable release. It extends an existing evidence-backed vendor-risk service rather than
replacing it. All business records and review identities in the demonstration are synthetic.

![Inventory decision review](screenshots/02-decision-review.png)

## A 90-second walkthrough

1. Open the workbench as Alex Morgan, Planner, and select SKU-A / Manchester DC.
2. Inspect the forecast chart and reorder rule: lead-time demand plus buffer minus stock position.
3. Request the supplier record. The API denies planner access; Sam Rivera, Steward, can open it.
4. As Jordan Lee, Approver, approve the exact revision and export its decision record.
5. As the planner, change the supplier lead time from 7 to 14 days. The dependency scope identifies
   related cases, and the durable worker publishes new recommendations.
6. Compare revisions. The old approval cannot release the changed decision; approve the new
   revision as a different authorised user, then inspect its export and audit references.

Use the [setup guide](runbook.md) to run this on a local or hosted PostgreSQL database.
[Browser screenshots](screenshots/) and the [proof pack](../proofs/inventory/README.md) let a
reviewer inspect the scenario without creating a Microsoft tenant.

## Code to inspect

| Question | Implementation |
|---|---|
| How are event and snapshot grains, corrections and quarantine handled? | `packages/domain/evidenceguard_domain/inventory_data.py`; `fixtures/inventory/` |
| How are models compared without future leakage? | `packages/domain/evidenceguard_domain/inventory_forecast.py` |
| Who calculates the quantity? | `inventory_workspace.py` and `inventory.py` in the domain package; deterministic lead-time rule |
| How are supplier dependencies represented? | Domain `inventory_graph.py`; worker `inventory_cloud.py`; `inventory_graph_seed.py` |
| What binds evidence, analytical quality and the advisory? | Domain `InventoryAnalyticalHandoff` and `InventoryReviewEnvelope` in `inventory_workspace.py` |
| Where are access, source generations and exact approval enforced? | `packages/persistence/evidenceguard_persistence/inventory.py`; API `inventory_app.py` |
| How does identity work? | API `inventory_identity.py`; current stored grants and separate synthetic/Entra session modes |
| How does background recomputation survive retries? | Worker `inventory_handler.py`, `inventory_run.py` and the existing shared `runtime.py` |
| Where are the Microsoft integrations? | Fabric notebook under `infra/fabric/`; worker `inventory_cloud.py`, `inventory_import.py`; Cosmos Bicep under `infra/azure/` |
| What protects the existing vendor-risk behavior? | Default API/registry remain separate; original packaging, quote, API and PostgreSQL tests |

The GUI is packaged static HTML/CSS/JavaScript served by FastAPI, with real API and worker
interactions. Its charts and data-quality views use the stored analytical outputs.

## Engineering evidence

The [check receipt](../proofs/inventory/2026-12-12-workbench-checks.json) records the full local
regression and focused follow-up checks against the implementation commit. The
[browser receipt](../proofs/inventory/2026-12-12-workbench-browser.json) contains expected and
observed quantities, source/run identifiers, decision hashes and the denied stale export.
The [control matrix](controls.md) maps access, change control, logging and recovery to tests.

The free workspace uses deterministic explanations and local dependency traversal. Fabric,
OneLake, Entra, Cosmos Gremlin and Azure OpenAI are optional integration paths with explicit
configuration. The receipts identify their execution scope; local identifiers and offline
adapter checks remain distinct from Microsoft service receipts.

## Portfolio wording

“Built EvidenceGuard, an evidence-backed decision review platform combining vendor-risk RAG
with a governed inventory workbench. Implemented chronological demand forecasting, supplier
dependency analysis, protected evidence retrieval, durable PostgreSQL jobs, immutable decision
revisions and independent approval with stale-export prevention. Added integration paths for
Microsoft Fabric/OneLake, Entra ID, Cosmos DB for Gremlin and Azure OpenAI.”

For a CV, foreground Python, FastAPI, PostgreSQL/pgvector, data modelling, forecasting,
knowledge-graph modelling, access control, auditability and CI. Describe the Microsoft work as
portfolio integration engineering and keep production-platform experience separate. The
risk/control evidence is ISO 27001-aligned engineering evidence, not certification.
