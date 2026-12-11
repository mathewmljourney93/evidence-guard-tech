# Requirement to proof map

Each proof is labelled verified locally, verified on Microsoft's platform, simulated or design-only.
The local concept is not the requested native platform evidence. A blank run ID is a blocker,
never a successful run. Start at [the plan](../plans/feat-governed-inventory-decisions.md).

| Workstream | Existing reuse / gap | Demo moment | Test or expected evidence | Available now / blocked |
|---|---|---|---|---|
| 1 Data engineering | Existing ingestion is documents, not facts | Bad row quarantined; replay unchanged; correction accepted | Event-key merge, snapshot grain, reason codes, run/source digests; real pipeline run ID and observed catalog lineage | Local fixture now; Fabric tenant/capacity/workspace required |
| 2 ML | No inventory forecasting | Show baseline/candidate errors and deterministic reorder | Rolling chronological backtests; cutoff mutation test; MAE and unmet demand units; MLflow model/run/dataset and prediction IDs | Pure local forecasts now; Fabric Data Science/MLflow tracking blocked |
| 3 Graph | No dependency graph | Delay affects SKU-A at Site-A but not Site-B | Typed Supplier->Component->SKU->Site known paths including unaffected sites; Gremlin observed response and request charge | Local traversal now; Cosmos Gremlin account and budget approval required |
| 4 Verification | Frozen retrieval, quotes, wrapper hashes, exact approval, audit exist for vendor risk | Numeric tamper denied; new recommendation rejects old approval | Frozen handoff includes versions, rule, predictions, graph and sources; distinct approver; stale/unknown freshness denies export | Local domain contract now; PostgreSQL app integration and Azure OpenAI remain |
| 5 Security/ops | Tenant-scoped API keys; reviewer/approver/admin; safe logs; CI | Planner cannot read restricted supplier evidence | Deny before payload/model, tenant isolation, permission change, author separation, stale approval; Entra non-admin identities and workload grants | Trusted local identities now; Entra tenant and service permissions blocked |

## Release gates

- Original unit and integration tests, OpenAPI compatibility and packaging boundaries preserved.
- PostgreSQL inventory history is durable, append-only, tenant-bound and transactionally exported.
- Worker handoff/retries use existing fenced writes; failed runs cannot replace authoritative output.
- Planner sees approved public facts only; reviewer can inspect restricted sources; approver cannot
  approve own revision. No direct lakehouse/graph access bypass for planner.
- Actual Azure-mode JWT signature/issuer/audience/expiry checks and current permission revocation.
- Live source changes between approval and export, or unknown freshness, deny release.
- Real tenant, region, service availability and cost estimate checked before any provisioning.
- Independent architecture, data-quality and access-control review; no claims of ISO certification.
