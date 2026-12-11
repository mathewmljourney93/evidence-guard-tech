# Inventory proof pack

This pack is a **local concept proof**, not a completed Microsoft platform demo.

Run `uv run --locked python -m evidenceguard_worker.inventory_demo` from the repo root.
The machine-readable [local result](local-demo.json) is deterministic.
The [frozen revision 2](local-revision-2.json) contains complete synthetic reviewer evidence;
its digest matches the released revision. It is not a planner-facing payload or a database audit. Local run IDs prefixed
`local-` are fixture identifiers, not Microsoft execution receipts. No real identities, orders
or supplier records are involved. [Requirements](../../inventory/requirements.md) remain the
acceptance checklist across all five workstreams.

| Proof | Expected | Observed | Classification |
|---|---|---|---|
| Batch validation | Bad negative sale quarantined | 71 valid facts, 1 invalid row | Verified locally |
| Replay and correction | No duplicate facts; correction replaces only same key | 71 facts after replay and corrected sale-000=6; older replay cannot revert | Verified locally |
| Forecast comparison | Retain baseline unless candidate improves MAE | Seasonal naive MAE 0.5 units, weekday mean 1.6667; baseline retained | Verified locally |
| Operational exposure | Report unmet demand under explicit fixture assumptions | Baseline 21 uncovered units over 6 folds, zero stock/buffer, delivery before fold | Verified locally |
| Dependency scope | SUP-A affects SKU-A/SITE-A, excludes SKU-B/SITE-B | Exact typed path and all three edge source IDs checked | Verified locally |
| Supplier delay | Lead horizon doubles 7->14 days | Reorder 55->125 units with stock=20, buffer=5 | Verified locally |
| Restricted source | Planner denied; specifically granted steward allowed | Both paths tested; grant removal denies | Verified locally with trusted test actors |
| Advisory numeric check | Quantity/schema/citation mismatch fails | Frozen claim validated; numeric/schema/source tampering denied | Verified locally; no LLM call |
| Approval and release | Author denied; old approval cannot release new version | Separate approver releases revision 2; exact hash retained | Verified locally |
| Freshness/permissions | Missing, expired or changed observation and revoked approver fail | Denials exercised; safe release omits restricted source metadata | Verified locally; no distributed atomicity proof |
| Native Fabric/OneLake lineage and pipeline | Real run, quarantine and catalog evidence | No tenant; prepared notebook only | Design-only |
| Fabric Data Science/MLflow | Native model/version/run/dataset/predictions | Notebook prepared; no experiment run or registered model | Design-only |
| Cosmos Gremlin | Real traversal/request ID/RU result | No account; local graph only | Design-only for Azure |
| Entra and Azure OpenAI | Real non-admin identity and authorised model path | No tenant/deployment; no adapter | Design-only |
| PostgreSQL inventory state/API/worker | Durable audit and fenced import/export | Not implemented; existing vendor risk preserved | Design-only for inventory |

## Local verification

[Verification record](verification.json): 6,143 passed, 482 PostgreSQL-dependent tests skipped.
The 21 inventory tests, lint, formatting, mypy, wheel build and isolated installed-wheel demo
pass. Independent architecture/data-quality and security review: `VERDICT: ready` for this local
concept. No full CI, container, Gitleaks or Microsoft-platform execution is claimed.

## Follow-up local verification

[Audit verification](audit-verification.json), 2026-12-12: 6,144 passed and 482 database tests
skipped after ingestion fixes and dependency upgrades. Inventory tests: 22 passed; independent
architecture and security re-review: `VERDICT: ready`. The demo output is unchanged.

## Real platform receipt template

Do not populate these with generated values or substitute local IDs:

```json
{
  "proof_level": "design-only",
  "tenant_region": null,
  "workspace_id": null,
  "lakehouse_id": null,
  "pipeline_run_id": null,
  "delta_versions": null,
  "mlflow_run_id": null,
  "registered_model_version": null,
  "cosmos_request_id": null,
  "cosmos_request_charge": null,
  "entra_non_admin_test_result": null,
  "azure_openai_deployment_and_call_id": null,
  "observed_lineage_links": [],
  "expected_vs_observed": "not run"
}
```

## 90-second local concept demonstration

0-15s: run the module. Point to the bad row, quarantine count and replay/correction assertions.
15-30s: compare the two models; baseline wins on MAE. Show the 7->14 day delay and 55->125 rule.
30-45s: show affected SKU-A/SITE-A and unaffected SKU-B/SITE-B plus graph path test.
45-65s: planner restricted-source denial, numeric tamper tests and old-approval denial.
65-80s: separate approver releases exact revision 2; source-change/expiry/revocation tests fail.
80-90s: open the handoff schema and requirement map; state which Microsoft proofs are missing.

This script does not meet the original real-platform definition of done. Replace each local
moment only after executing the corresponding platform receipt, access and persistence tests.

## Portfolio wording supported by this pack

“Extended EvidenceGuard with a synthetic governed-inventory concept: versioned data validation,
chronological demand forecasting, dependency impact analysis, deterministic reorder verification,
evidence access policy and revision-bound independent approval. Built a tested local demonstrator
and prepared a Microsoft Fabric trial notebook and Azure integration plan.”

Do not claim deployed Fabric/Cosmos/Entra/Azure OpenAI, production Microsoft platform ownership,
ISO 27001 compliance/certification, or durable inventory audit from these local tests.
