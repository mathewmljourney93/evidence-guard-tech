# ADR-0030: Inventory is an additive, versioned analytical handoff

Historical first-slice decision. The integrated application extends this decision in
[ADR-0031](0031-inventory-workbench-authority.md). The implementation constraints below describe
the original concept stage.

The inventory workflow uses a distinct digest/schema from the vendor report wrapper. Existing
vendor routes, quote verifier, model contracts, worker registry and database migrations stay
unchanged. A pure local domain module can test arithmetic and approval rules without claiming
an Azure identity or PostgreSQL inventory state. No inventory API is exposed yet.

The analytical authority owns predictions and deterministic quantity. Application review state
belongs in PostgreSQL when integrated. Each handoff freezes source versions/digests, pipeline,
forecast/model, graph paths, cutoff and rule inputs. A remote source change creates a new
revision, never rewrites an approved historical record. Source identifiers are not bearer grants.

| Alternative | Why not |
|---|---|
| Treat numeric records as document quotations | Proves text existence, not arithmetic |
| Extend legacy vendor wrapper hash in place | Changes existing public semantics and tests |
| Local graph called Cosmos proof | Misrepresents execution environment |
| Claim managed identity directly authenticates Gremlin | Microsoft's connector guidance describes connection-string retrieval |
| Add a standalone Purview account | Current guidance says new governance accounts cannot be created |
| Cache freshness and call export atomic | Leaves a source-change race; deployed release needs authority-controlled versioning |
| Add Azure SDK dependencies to vendor risk | Couples local risk tests to unrelated infrastructure |

Consequences: pure code is useful but insufficient for data-boundary security. The trusted local
caller supplies ActorContext and current grants. Before exposing inventory through HTTP, add
server-derived Entra identity/current grants, a filtered loader, fenced writes, transactional
revision/audit storage and conditional authoritative release. Never return raw Recommendation
objects to planners: they contain restricted reference metadata. The planner release projection
contains only the approved SKU/site/quantity and revision digest.

No Azure OpenAI adapter is implemented in this slice. A future adapter must extend the shared
validated model boundary, enforce authorisation before retrieval/calls, validate closed claims
and preserve the existing document quote checks. No unchecked free-text explanation is exported.
