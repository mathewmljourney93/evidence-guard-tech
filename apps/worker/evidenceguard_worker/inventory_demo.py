"""Run the synthetic concept with python -m evidenceguard_worker.inventory_demo.

No database, remote request, model call or live Azure identity. Output contains proof metadata
and planner-safe release only; restricted evidence payloads never enter the result.
"""

import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import UUID

from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import (
    AdvisoryDraft,
    FreshnessObservation,
    InventoryConflictError,
    InventoryDeniedError,
    InventoryGrant,
    InventoryRevision,
    NumericClaim,
    Prediction,
    Recommendation,
    SourceRef,
    approve_inventory,
    digest,
    export_inventory,
    require_source,
    verify_draft,
)
from evidenceguard_domain.inventory_data import RawBatch, merge_facts, validate_batch
from evidenceguard_domain.inventory_forecast import DailyDemand, backtest, forecast
from evidenceguard_domain.inventory_graph import DependencyEdge, affected_paths

TENANT = UUID("00000000-0000-4000-8000-000000000001")
AUTHOR = UUID("00000000-0000-4000-8000-000000000002")
APPROVER = UUID("00000000-0000-4000-8000-000000000003")


def fixture_demand(root: Path) -> tuple[DailyDemand, ...]:
    batch = validate_batch(
        RawBatch(
            batch_id="local-batch-001",
            content=(root / "sales-batch.ndjson").read_bytes().decode("utf-8"),
        )
    )
    facts = merge_facts((), batch.accepted)
    totals: dict[date, int] = {}
    for fact in facts:
        if fact.kind == "sale" and fact.sku == "SKU-A" and fact.site == "SITE-A":
            totals[fact.day] = totals.get(fact.day, 0) + fact.units
    days = sorted(totals)
    return tuple(DailyDemand(day, totals[day]) for day in days)


def fixture_recommendation(root: Path, lead_days: int = 7) -> Recommendation:
    edges = tuple(
        DependencyEdge.model_validate(e)
        for e in json.loads((root / "dependencies.json").read_bytes().decode("utf-8"))
    )
    demand = fixture_demand(root)
    lead_source = (root / "supplier-lead-times.json").read_bytes()
    lead = json.loads(lead_source)
    if lead_days not in (lead["lead_days"], lead["delayed_lead_days"]):
        raise ValueError("unsupported_fixture_lead_time")
    batch = validate_batch(
        RawBatch(
            batch_id="local-batch-001",
            content=(root / "sales-batch.ndjson").read_bytes().decode("utf-8"),
        )
    )
    snapshots = [
        f
        for f in batch.accepted
        if f.kind == "snapshot" and f.sku == "SKU-A" and f.site == "SITE-A"
    ]
    stock = max(snapshots, key=lambda f: f.day)
    buffer = lead["buffer_units"]
    model = backtest(demand).selected
    cutoff = demand[-1].day
    if stock.day != cutoff:
        raise ValueError("snapshot_cutoff_mismatch")
    predictions = tuple(
        Prediction(day=cutoff + timedelta(days=i + 1), units=n)
        for i, n in enumerate(forecast(demand, cutoff, lead_days, model))
    )
    # Source digests bind the exact fixture bytes, not invented Microsoft resource IDs.
    graph_sha = hashlib.sha256((root / "dependencies.json").read_bytes()).hexdigest()
    demand_sha = hashlib.sha256(
        json.dumps([(d.day.isoformat(), d.units) for d in demand]).encode()
    ).hexdigest()
    refs = tuple(
        SourceRef(source_id=e.source_id, version="1", sha256=graph_sha, restricted=True)
        for e in edges
        if e.source_id in {"edge-1", "edge-2", "edge-3"}
    )
    inputs_sha = hashlib.sha256(
        json.dumps(
            {
                "demand": demand_sha,
                "on_hand": stock.units,
                "lead_days": lead_days,
                "buffer": buffer,
                "on_order": 0,
                "allocated": 0,
            }
        ).encode()
    ).hexdigest()
    return Recommendation(
        tenant_id=TENANT,
        sku="SKU-A",
        site="SITE-A",
        as_of=cutoff,
        authority_version=f"local-delay-{lead_days}",
        proof="local",
        pipeline_run_id=f"local-pipeline-{lead_days}",
        dataset_version=demand_sha,
        forecast_run_id=f"local-forecast-{lead_days}",
        model_version=model,
        training_cutoff=cutoff,
        predictions=predictions,
        on_hand=stock.units,
        on_order=0,
        allocated=0,
        buffer=buffer,
        lead_days=lead_days,
        quantity=max(0, sum(p.units for p in predictions) + buffer - stock.units),
        graph_run_id="local-graph-001",
        graph_paths=affected_paths("SUP-A", edges),
        sources=(
            SourceRef(
                source_id="curated-recommendation",
                version=f"local-delay-{lead_days}",
                sha256=inputs_sha,
                restricted=False,
            ),
            SourceRef(
                source_id="sales-batch", version="1", sha256=batch.raw_sha256, restricted=False
            ),
            SourceRef(
                source_id="supplier-lead-SUP-A",
                version=str(lead["version"]),
                sha256=hashlib.sha256(lead_source).hexdigest(),
                restricted=True,
            ),
            *refs,
        ),
    )


def run_demo(root: Path) -> dict[str, object]:
    raw = RawBatch(
        batch_id="local-batch-001",
        content=(root / "sales-batch.ndjson").read_bytes().decode("utf-8"),
    )
    batch = validate_batch(raw)
    facts = merge_facts((), batch.accepted)
    assert merge_facts(facts, batch.accepted) == facts
    corrected = validate_batch(
        RawBatch(
            batch_id="local-correction-001",
            content=(root / "correction.ndjson").read_bytes().decode("utf-8"),
        )
    )
    after = merge_facts(facts, corrected.accepted)
    assert len(after) == len(facts)
    planner = ActorContext(tenant_id=TENANT, actor_id=AUTHOR, role=Role.REVIEWER)
    approver = ActorContext(tenant_id=TENANT, actor_id=APPROVER, role=Role.APPROVER)
    planner_grant = InventoryGrant(tenant_id=TENANT, actor_id=AUTHOR, duties=("planner",))
    approver_grant = InventoryGrant(tenant_id=TENANT, actor_id=APPROVER, duties=("approver",))
    old = InventoryRevision(
        review_id=TENANT, revision=1, author_id=AUTHOR, recommendation=fixture_recommendation(root)
    )
    new = InventoryRevision(
        review_id=TENANT,
        revision=2,
        author_id=AUTHOR,
        recommendation=fixture_recommendation(root, 14),
    )
    old_approval = approve_inventory(approver, approver_grant, old, digest(old))
    denied = False
    try:
        require_source(planner, planner_grant, new.recommendation, "edge-1")
    except InventoryDeniedError:
        denied = True
    assert denied
    draft = AdvisoryDraft(
        recommendation_sha256=digest(new.recommendation),
        claims=(
            NumericClaim(
                field="quantity",
                value=new.recommendation.quantity,
                source_id="curated-recommendation",
            ),
        ),
    )
    verify_draft(planner, planner_grant, new.recommendation, draft)
    now = datetime(2026, 12, 11, tzinfo=UTC)
    observation = FreshnessObservation(
        authority_version=new.recommendation.authority_version,
        recommendation_sha256=digest(new.recommendation),
        observed_at=now,
        valid_until=now + timedelta(seconds=30),
    )
    stale_denied = False
    try:
        export_inventory(
            planner, planner_grant, new, old_approval, approver, approver_grant, observation, now
        )
    except InventoryConflictError:
        stale_denied = True
    assert stale_denied
    approval = approve_inventory(approver, approver_grant, new, digest(new))
    release = export_inventory(
        planner, planner_grant, new, approval, approver, approver_grant, observation, now
    )
    demand = fixture_demand(root)
    metrics = backtest(demand)
    return {
        "proof_level": "verified locally",
        "limitations": (
            "No Fabric, Azure identity, Cosmos, Azure OpenAI or PostgreSQL inventory proof"
        ),
        "batch_id": batch.batch_id,
        "raw_sha256": batch.raw_sha256,
        "accepted": len(facts),
        "quarantined": len(batch.quarantine),
        "replay_idempotent": True,
        "correction_fact_count": len(after),
        "selected_model": metrics.selected,
        "baseline_mae": float(metrics.baseline_mae),
        "candidate_mae": float(metrics.candidate_mae),
        "baseline_uncovered_units": metrics.baseline_uncovered_units,
        "folds": metrics.folds,
        "affected": [f"{p.sku}/{p.site}" for p in new.recommendation.graph_paths],
        "unaffected": "SKU-B/SITE-B",
        "before_quantity": old.recommendation.quantity,
        "after_quantity": new.recommendation.quantity,
        "planner_restricted_read_denied": denied,
        "old_approval_denied": stale_denied,
        "release": json.loads(release),
    }


def main() -> None:
    root = Path("fixtures/inventory")
    print(json.dumps(run_demo(root), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
