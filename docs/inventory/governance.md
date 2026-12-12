# Fabric governance and source traceability

Design guidance checked against Microsoft Learn on 12 December 2026.

OneLake catalog is the Fabric discovery and governance entry point. Inspect the lakehouse,
notebook and pipeline in its item details and lineage views; retain screenshots identifying
which relationships are actually displayed. A table schema view does not establish column
lineage, and an application source reference does not establish native row lineage.

Microsoft is consolidating data governance in Fabric. New standalone Purview data governance
accounts cannot be created; existing governance capabilities remain in maintenance through
12 November 2027. This project therefore uses Fabric governance rather than requiring a new
Purview governance account. Purview information protection, audit, risk and compliance features
are a separate concern and are not all being retired.

The application complements the catalog with exact raw hashes, event versions, pipeline and
forecast run references, prediction manifests, graph edge source IDs and immutable review
hashes. These links explain the numerical decision even where native catalog relationships
are coarser. They also connect the analytical output to the application approval and release.

| Boundary | Recorded evidence |
|---|---|
| Raw to validated | Exact batch digest, quarantine reason/ordinal, fact key/version |
| Validated to analytical | Frozen dataset and contributing source manifest |
| Forecast to recommendation | Model/cutoff/run, evaluation and prediction hashes, rule inputs |
| Recommendation to release | Source generation, review envelope, distinct approver, export hash |

Official references:

- [OneLake catalog overview](https://learn.microsoft.com/en-us/fabric/get-started/onelake-data-hub)
- [Catalog item details and lineage](https://learn.microsoft.com/en-us/fabric/governance/onelake-catalog-item-details)
- [Purview data governance FAQ and transition](https://learn.microsoft.com/en-us/purview/data-governance-faq)
- [Fabric metadata and lineage in existing Purview environments](https://learn.microsoft.com/en-us/purview/data-map-lineage-fabric)
- [Fabric trial eligibility and regional availability](https://learn.microsoft.com/en-us/fabric/fundamentals/fabric-trial)

Account setup remains a deliberate operator step: inspect the tenant's offered trial regions,
capacity expiry, service permissions and zero-charge entitlement before enabling any adapter.
The repository does not select a billable capacity if a trial is unavailable.
