# Review EvidenceGuard in 90 seconds

1. Open the inventory workbench as Alex Morgan, Planner. Inspect SKU-A / Manchester DC: 55 units.
2. Review the demand chart, lead time, stock position, model comparison and explicit reorder formula.
3. Open Evidence & lineage and request the supplier record. The API denies planner access.
4. Switch to Sam Rivera, Steward, and open the same protected record.
5. Switch to Jordan Lee, Approver. Approve revision 1 and export the decision record.
6. Register a seven-day supplier delay. Affected approvals stop authorising release while the
   worker recalculates. SKU-A becomes a 125-unit recommendation.
7. Compare revisions, approve the new revision as a different authorised user, and inspect the
   pipeline and audit records tying the decision to its inputs.

The workbench runs entirely with synthetic data and free local providers. The machine-readable
records in this folder retain the earlier concept and audit results by date. Application checks
use real PostgreSQL, the shared durable worker, HTTP boundaries and browser interactions.

![Decision review](../../inventory/screenshots/02-decision-review.png)

The architectural proof is the control path: the model cannot set the quantity, imported source
flags cannot bypass classification, evidence belongs to a frozen revision, and the source
coordinator and exporter share a transaction lock. The author cannot approve their own revision.

Portfolio description: “Extended EvidenceGuard with a governed inventory workbench combining
synthetic data engineering, chronological demand forecasting, supplier dependency analysis,
versioned evidence, secure review duties and independent approval. Implemented a durable
PostgreSQL workflow with Microsoft Fabric, Entra, Cosmos Gremlin and Azure OpenAI adapters.”

The [connected-browser receipt](2026-12-12-workbench-browser.json) records actual local
pipeline/forecast IDs, dataset and review digests, expected-versus-observed quantities, a
blocked stale export and the final independent approval. Regenerate it with the browser
acceptance command and `--receipt PATH`; do not edit observed results by hand.

The [application check receipt](2026-12-12-workbench-checks.json) ties the local regression,
post-review checks, packaging and review verdicts to the implementation commit. Focused
reruns overlap the full suite and are recorded separately.
