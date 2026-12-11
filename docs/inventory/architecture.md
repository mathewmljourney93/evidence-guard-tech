# Data and identity boundaries

Solid arrows describe the target flow. The current executable concept implements pure local
validation, forecasts, traversal and policy only. Cloud services, inventory API/worker wiring,
PostgreSQL inventory state and Entra are not deployed or integration-verified.

```mermaid
flowchart TD
    subgraph analytical["Microsoft analytical boundary: planned trial"]
        raw["Synthetic inputs and raw archive"]
        pipe["Data Factory and OneLake validation"]
        ml["Fabric Data Science and MLflow"]
        handoff["Versioned curated handoff"]
        raw --> pipe --> ml --> handoff
    end
    subgraph graph["Azure graph boundary: design-only"]
        cosmos["Cosmos Gremlin dependencies"]
    end
    subgraph identity["Identity boundary: design-only"]
        entra["Entra identities and current grants"]
    end
    subgraph app["Application boundary: existing EvidenceGuard"]
        gate["Inventory authorisation and filtered retrieval: planned"]
        worker["Fenced inventory worker and numeric checks: planned"]
        pg["PostgreSQL inventory revisions and audit: planned"]
        release["Exact approval and conditional release: planned"]
        gate --> worker --> pg --> release
    end
    cosmos --> worker
    handoff --> worker
    entra --> gate
    ai["Azure OpenAI advisory draft: design-only"]
    worker --> ai --> worker
    release --> output["Planner-safe record: no purchase order"]
```

Do not give a planner workspace Contributor rights or direct unrestricted storage credentials.
Filtering must occur before source payload fetch and before model dispatch, and at the source
or service boundary that actually supplies the data. Merely returning a redacted JSON object
is insufficient if another API still exposes the lakehouse or supplier document.

The pure policy takes a trusted ActorContext and current grant; it does not authenticate.
`Recommendation` holds restricted reference metadata, so it is not a planner response model.
The local release projection returns SKU/site/quantity, exact revision hash and approver only.
The original vendor-risk API continues to use its existing API keys and role rules. Inventory
duties extend the concept without changing the global Role enum or vendor-risk behaviour.

The existing report lifecycle freezes document evidence by design. Inventory adds a separate
need: an external analytical authority can change. Never silently change that vendor-risk
snapshot promise. Use the distinct inventory schema and new review revision, retaining history.
