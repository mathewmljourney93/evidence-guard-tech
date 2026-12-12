# Inventory contract and grain

All records are synthetic. Schema: `evidenceguard.inventory-handoff.v1` in
`evidenceguard_domain.inventory.Recommendation`. Generate JSON Schema locally with
`Recommendation.model_json_schema()`; do not maintain a competing hand-written schema.

| Entity | Grain/key | Measures and semantics |
|---|---|---|
| Sale | source_id + event_id | Integer units sold at SKU/site/date. Sum events to daily demand. Same ID/version replay has no effect; higher source_version replaces; same version/different bytes fails |
| Stock snapshot | SKU + site + date | Integer on-hand at end of day; do not sum snapshots over dates. event_id is provenance, not the key. Versions correct that snapshot |
| Lead time | supplier + SKU + site + version | Calendar days, source-owned version, explicit 7->14 day delay |
| Graph edge | typed source/target + source_id | supplies, used_by, stocked_at; paths bind all three evidence IDs |
| Prediction | SKU + site + forecast run + target date | Demand units for each calendar day after cutoff; full contiguous lead-time horizon |
| Recommendation | tenant + SKU + site + authority version | max(0, lead-time demand + buffer - (on_hand + on_order - allocated)) |
| Review revision | tenant + review identity + revision + envelope digest | Author, exact frozen recommendation, history; never mutable in place |

`on_order=0`, `allocated=0` in this fixture. Buffer is five units, explicit policy rather than a
statistical safety-stock claim. Negative stock position is permitted by allocated stock; reorder
quantity never negative. All quantities are integer units. Sales are observed demand only under
the synthetic fixture assumption of no lost/censored sales; production demand estimation would
need a stockout adjustment. No real purchasing.

Local flow: validate NDJSON -> accepted/quarantine -> key/version merge -> daily sales ->
chronological model comparison -> lead-time batch predictions -> graph scope -> frozen handoff.
Raw bytes have a SHA-256; quarantine keeps reason and row ordinal, not sensitive payload. A
corrected batch retains its raw version; local merge returns a new immutable tuple. Failed merge
cannot modify the prior tuple. Out-of-order older versions cannot revert a correction.

The dataset version hashes the daily demand. Input references also hash the graph fixture and
curated rule inputs. Local fixture IDs use `local-`; they are not Microsoft pipeline/job IDs.
The Fabric notebook writes raw, validated, quarantine and curated tables and a final handoff.
Run manifests and explicit source/digest IDs close lineage gaps. Native catalog lineage is
recorded separately from application source references; source IDs do not imply native
row/column-level lineage.

Models: weekly seasonal naive and a weekday mean trained on available past days only. Six
non-overlapping seven-day rolling folds follow 28 training days. Select strictly lower mean
absolute error (units); ties keep the baseline. MAE tolerates zero-demand days. Uncovered units
assume one delivery before each fold, no starting stock and no buffer; this is an exposure
illustration, not a validated service-level simulation or economic optimisation.

The application wraps the recommendation in `InventoryReviewEnvelope`, binding advisory,
provider/model and `InventoryForecastQuality` digest. `InventoryAnalyticalHandoff` carries the
recommendation and matching quality together. Their Pydantic definitions in
`inventory_workspace.py` generate the authoritative schemas. The inventory schema migration
version is independent of the vendor-risk Alembic revision.
