# Inventory architecture

The inventory application extends EvidenceGuard with an opt-in application factory. It shares
the database infrastructure and durable job engine while keeping vendor-risk APIs, document
quote verification, report hashes and default worker registration intact.

```mermaid
flowchart TD
    subgraph client["Browser boundary"]
        ui["Inventory workbench"]
    end
    subgraph app["Application trust boundary"]
        api["Inventory API and current grants"]
        authority["PostgreSQL source coordinator"]
        jobs["Durable worker and lease fence"]
        compute["Forecast and numeric verification"]
        history["Immutable review envelope and audit"]
        release["Independent approval and conditional export"]
    end
    subgraph microsoft["Optional Microsoft data and identity boundary"]
        identity["Entra PKCE and signed JWT"]
        publisher["Fabric producer and immutable OneLake handoff"]
        graph["Cosmos Gremlin dependency paths"]
        model["Azure OpenAI numeric advisory"]
    end
    ui --> api
    identity --> api
    publisher -->|"Register source, then publish"| api
    api --> authority
    authority --> jobs
    jobs --> compute
    graph --> compute
    model --> compute
    compute --> history
    history --> release
    authority --> release
```

The inventory schema has its own ordered SQL migrations and readiness endpoint. Core vendor
Alembic remains at 0009. Immutable import, revision, approval and audit rows reject modification.
The migration owner is separate from runtime roles.

A review envelope binds the analytical recommendation, structured advisory, explanation provider
and model reference, and the quality manifest digest. This is a different schema from both the
standalone inventory policy value and the vendor-risk report wrapper. No legacy hash changes meaning.

Planners receive public projections. The server owns source classification: an imported flag
cannot make a supplier record public. Evidence requests name the reviewed revision and hash,
then use that revision's frozen input manifest and the caller's current source grants.

The author cannot approve their own revision. Export serialises with source registration and
publication, rechecks the current approver, and records the digest of the released bytes in the
same transaction. A registered source change, pending computation or expired publication lease
blocks release. Nothing places an order.

The free local mode supplies synthetic sessions, deterministic explanations and an in-process
dependency traversal behind these same boundaries. Microsoft workload credentials remain
server-side. Cosmos setup uses a separate writer credential; the worker uses a read-only key
where the Gremlin connector requires key authentication. OneLake and Azure OpenAI adapters
use workload tokens. Restrict outbound hosts and application origins through configuration.
