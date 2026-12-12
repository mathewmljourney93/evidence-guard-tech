"""Behavioural proofs of the local concept; no remote identity or platform claims."""

import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from itertools import permutations
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import (
    AdvisoryDraft,
    FreshnessObservation,
    InventoryConflictError,
    InventoryDeniedError,
    InventoryGrant,
    InventoryRevision,
    NumericClaim,
    Recommendation,
    approve_inventory,
    authorised_sources,
    digest,
    export_inventory,
    require_source,
    verify_draft,
)
from evidenceguard_domain.inventory_data import RawBatch, merge_facts, validate_batch
from evidenceguard_domain.inventory_forecast import DailyDemand, backtest, forecast
from evidenceguard_domain.inventory_graph import DependencyEdge, affected_paths
from evidenceguard_worker.inventory_demo import (
    APPROVER,
    AUTHOR,
    TENANT,
    fixture_recommendation,
    run_demo,
)

ROOT = Path(__file__).resolve().parents[1] / "fixtures/inventory"


@pytest.fixture
def rec() -> Recommendation:
    return fixture_recommendation(ROOT)


@pytest.fixture
def planner() -> ActorContext:
    return ActorContext(tenant_id=TENANT, actor_id=AUTHOR, role=Role.REVIEWER)


@pytest.fixture
def approver() -> ActorContext:
    return ActorContext(tenant_id=TENANT, actor_id=APPROVER, role=Role.APPROVER)


def grant(actor: ActorContext, duty: str = "planner") -> InventoryGrant:
    return InventoryGrant.model_validate(
        {"tenant_id": actor.tenant_id, "actor_id": actor.actor_id, "duties": (duty,)}
    )


def test_batch_quarantine_replay_correction_and_old_replay() -> None:
    batch = validate_batch(
        RawBatch(batch_id="b1", content=(ROOT / "sales-batch.ndjson").read_text())
    )
    assert len(batch.accepted) == 71
    assert [(q.row_no, q.reason) for q in batch.quarantine] == [(72, "invalid_schema")]
    initial = merge_facts((), batch.accepted)
    assert merge_facts(initial, batch.accepted) == initial
    correction = validate_batch(
        RawBatch(batch_id="b2", content=(ROOT / "correction.ndjson").read_text())
    )
    corrected = merge_facts(initial, correction.accepted)
    assert len(corrected) == 71
    assert next(f.units for f in corrected if f.event_id == "sale-000") == 6
    assert merge_facts(corrected, batch.accepted) == corrected
    bad_version = correction.accepted[0].model_copy(update={"units": 999})
    with pytest.raises(ValueError, match="conflicting_source_version"):
        merge_facts(corrected, (bad_version,))
    assert next(f.units for f in initial if f.event_id == "sale-000") == 5


def test_conflicting_duplicate_rows_are_not_arbitrarily_selected() -> None:
    row = json.loads((ROOT / "sales-batch.ndjson").read_text().splitlines()[0])
    lines = [
        json.dumps(row),
        json.dumps(row),
        "invalid-json",
        json.dumps(dict(row, units=30)),
        json.dumps(row),
    ]
    batch = validate_batch(RawBatch(batch_id="conflict", content="\n".join(lines)))
    assert batch.accepted == ()
    assert [(q.row_no, q.reason) for q in batch.quarantine] == [
        (1, "conflicting_key"),
        (2, "conflicting_key"),
        (3, "invalid_schema"),
        (4, "conflicting_key"),
        (5, "conflicting_key"),
    ]


def test_merge_conflicts_cannot_hide_behind_a_higher_version() -> None:
    row = (ROOT / "correction.ndjson").read_text().splitlines()[0]
    original = validate_batch(RawBatch(batch_id="original", content=row)).accepted[0]
    conflict = original.model_copy(update={"units": original.units + 1})
    newer = original.model_copy(update={"source_version": original.source_version + 1})
    for incoming in permutations((original, conflict, newer)):
        with pytest.raises(ValueError, match="conflicting_source_version"):
            merge_facts((), incoming)
    # Retain the existing correction while checking conflicts within an older replay.
    for incoming in permutations((original, conflict)):
        with pytest.raises(ValueError, match="conflicting_source_version"):
            merge_facts((newer,), incoming)
    for incoming in permutations((original, newer)):
        assert merge_facts((), incoming) == (newer,)
    assert merge_facts((newer,), (original,)) == (newer,)


def test_snapshot_grain_is_sku_site_day_not_event_id() -> None:
    rows = (ROOT / "sales-batch.ndjson").read_text().splitlines()
    stock = json.loads(rows[-2])
    batch = validate_batch(
        RawBatch(
            batch_id="snapshots",
            content="\n".join([rows[-2], json.dumps(dict(stock, event_id="other", units=90))]),
        )
    )
    assert batch.accepted == ()


def test_chronological_forecast_cannot_see_future_demand() -> None:
    series = tuple(DailyDemand(date(2026, 1, 1) + timedelta(days=i), i % 7 + 1) for i in range(56))
    cutoff = series[34].day
    poisoned = tuple(replace(d, units=9999) if d.day > cutoff else d for d in series)
    for model in ("seasonal-naive-v1", "weekday-mean-v1"):
        assert forecast(series, cutoff, 14, model) == forecast(poisoned, cutoff, 14, model)
    result = backtest(series)
    assert result.selected == "seasonal-naive-v1"  # ties retain baseline
    assert result.baseline_mae == 0
    with pytest.raises(ValueError, match="incomplete_daily_series"):
        forecast(series[:10] + series[11:], series[-1].day, 7, "seasonal-naive-v1")


def test_graph_known_answer_includes_paths_and_excludes_other_site() -> None:
    edges = tuple(
        DependencyEdge.model_validate(e)
        for e in json.loads((ROOT / "dependencies.json").read_text())
    )
    paths = affected_paths("SUP-A", edges)
    assert [(p.supplier, p.component, p.sku, p.site) for p in paths] == [
        ("SUP-A", "COMP-A", "SKU-A", "SITE-A")
    ]
    assert paths[0].edge_source_ids == ("edge-1", "edge-2", "edge-3")
    assert affected_paths("unknown", edges) == ()
    assert affected_paths("SUP-A", (*edges, edges[0])) == paths


@pytest.mark.parametrize(
    "update",
    [
        {"quantity": 999},
        {"lead_days": 14},
        {"on_hand": -1},
        {"quantity": True},
        {"training_cutoff": "2030-01-01"},
        {"schema_version": "v2"},
        {"extra": "forbidden"},
    ],
)
def test_handoff_rejects_numeric_and_schema_tampering(
    rec: Recommendation, update: dict[str, object]
) -> None:
    with pytest.raises(ValidationError):
        rec.model_copy(update=update)


def test_restricted_source_denied_before_fetch_and_permission_change(
    rec: Recommendation, planner: ActorContext
) -> None:
    public = authorised_sources(planner, grant(planner), rec)
    assert [s.source_id for s in public] == ["curated-recommendation", "sales-batch"]
    with pytest.raises(InventoryDeniedError):
        require_source(planner, grant(planner), rec, "edge-1")
    steward = InventoryGrant(
        tenant_id=TENANT, actor_id=AUTHOR, duties=("steward",), restricted_sources=("edge-1",)
    )
    require_source(planner, steward, rec, "edge-1")
    with pytest.raises(InventoryDeniedError):
        require_source(
            planner, steward.model_copy(update={"restricted_sources": ()}), rec, "edge-1"
        )
    for source_id in ("edge-1", "nonexistent"):
        with pytest.raises(InventoryDeniedError, match=r"^inventory_access_denied$"):
            require_source(planner, grant(planner), rec, source_id)


def test_tenant_spoof_admin_and_mismatched_grant_denied(
    rec: Recommendation, planner: ActorContext
) -> None:
    for actor, current in (
        (planner.model_copy(update={"tenant_id": uuid4()}), grant(planner)),
        (planner.model_copy(update={"role": Role.ADMIN}), grant(planner)),
        (planner, grant(planner).model_copy(update={"actor_id": uuid4()})),
        (planner, grant(planner).model_copy(update={"duties": ()})),
    ):
        with pytest.raises(InventoryDeniedError):
            authorised_sources(actor, current, rec)


def test_numeric_claims_must_match_frozen_inputs_and_accessible_source(
    rec: Recommendation, planner: ActorContext
) -> None:
    good = AdvisoryDraft(
        recommendation_sha256=digest(rec),
        claims=(
            NumericClaim(field="quantity", value=rec.quantity, source_id="curated-recommendation"),
        ),
    )
    verify_draft(planner, grant(planner), rec, good)
    with pytest.raises(InventoryConflictError):
        verify_draft(
            planner,
            grant(planner),
            rec,
            good.model_copy(update={"claims": (good.claims[0].model_copy(update={"value": 999}),)}),
        )
    with pytest.raises(InventoryDeniedError):
        verify_draft(
            planner,
            grant(planner),
            rec,
            good.model_copy(
                update={"claims": (good.claims[0].model_copy(update={"source_id": "edge-1"}),)}
            ),
        )
    with pytest.raises(InventoryConflictError):
        verify_draft(
            planner, grant(planner), rec, good.model_copy(update={"claims": good.claims * 2})
        )


def test_approval_freshness_revocation_and_safe_release(
    rec: Recommendation, planner: ActorContext, approver: ActorContext
) -> None:
    revision = InventoryRevision(review_id=TENANT, revision=1, author_id=AUTHOR, recommendation=rec)
    approver_grant = grant(approver, "approver")
    approval = approve_inventory(approver, approver_grant, revision, digest(revision))
    with pytest.raises(InventoryConflictError):
        approve_inventory(
            planner.model_copy(update={"role": Role.APPROVER}),
            grant(planner, "approver"),
            revision,
            digest(revision),
        )
    with pytest.raises(InventoryDeniedError):
        approve_inventory(planner, grant(planner), revision, digest(revision))
    now = datetime(2026, 12, 11, tzinfo=UTC)
    observation = FreshnessObservation(
        authority_version=rec.authority_version,
        recommendation_sha256=digest(rec),
        observed_at=now,
        valid_until=now + timedelta(seconds=30),
    )
    body = export_inventory(
        planner, grant(planner), revision, approval, approver, approver_grant, observation, now
    )
    assert json.loads(body)["quantity"] == rec.quantity
    assert b"edge-1" not in body and b"SUP-A" not in body
    for stale in (
        None,
        observation.model_copy(update={"authority_version": "new"}),
        observation.model_copy(update={"recommendation_sha256": "f" * 64}),
        observation.model_copy(
            update={
                "observed_at": now - timedelta(minutes=1),
                "valid_until": now - timedelta(seconds=1),
            }
        ),
    ):
        with pytest.raises(InventoryConflictError):
            export_inventory(
                planner, grant(planner), revision, approval, approver, approver_grant, stale, now
            )
    with pytest.raises(InventoryDeniedError):
        export_inventory(
            planner,
            grant(planner),
            revision,
            approval,
            approver,
            approver_grant.model_copy(update={"duties": ()}),
            observation,
            now,
        )
    changed = revision.model_copy(
        update={"revision": 2, "recommendation": fixture_recommendation(ROOT, 14)}
    )
    with pytest.raises(InventoryConflictError):
        export_inventory(
            planner, grant(planner), changed, approval, approver, approver_grant, observation, now
        )


def test_demo_expected_observed_and_no_restricted_payload(
    capsys: pytest.CaptureFixture[str],
) -> None:
    result = run_demo(ROOT)
    assert result["proof_level"] == "verified locally"
    assert result["planner_restricted_read_denied"] is True
    assert result["old_approval_denied"] is True
    assert result["accepted"] == 71
    assert result["quarantined"] == 1
    assert capsys.readouterr().out == ""


def test_raw_digest_is_exact_file_bytes_and_preserves_whitespace() -> None:
    import hashlib

    payload = (ROOT / "sales-batch.ndjson").read_bytes()
    raw = RawBatch(batch_id="raw", content=payload.decode("utf-8"))
    assert raw.content.encode("utf-8") == payload
    assert validate_batch(raw).raw_sha256 == hashlib.sha256(payload).hexdigest()
    padded = RawBatch(batch_id="padded", content=" \n" + raw.content + "\n ")
    assert padded.content.startswith(" \n") and padded.content.endswith("\n ")


def test_foreign_stock_and_sales_cannot_affect_local_recommendation(tmp_path: Path) -> None:
    import shutil

    for source in ROOT.iterdir():
        shutil.copy(source, tmp_path / source.name)
    original = fixture_recommendation(tmp_path)
    raw = tmp_path / "sales-batch.ndjson"
    foreign = {
        "source_id": "other-feed",
        "source_version": 1,
        "kind": "snapshot",
        "event_id": "foreign-stock",
        "sku": "SKU-B",
        "site": "SITE-B",
        "day": "2026-10-10",
        "units": 999,
    }
    with raw.open("a") as out:
        out.write(json.dumps(foreign) + "\n")
        out.write(json.dumps(dict(foreign, kind="sale", event_id="foreign-sale")) + "\n")
    changed = fixture_recommendation(tmp_path)
    assert changed.quantity == original.quantity
    assert changed.on_hand == original.on_hand
    assert changed.predictions == original.predictions
    future = dict(foreign, sku="SKU-A", site="SITE-A", event_id="future-stock")
    with raw.open("a") as out:
        out.write(json.dumps(future) + "\n")
    with pytest.raises(ValueError, match="snapshot_cutoff_mismatch"):
        fixture_recommendation(tmp_path)


def test_approval_cannot_cross_review_identity(rec: Recommendation, approver: ActorContext) -> None:
    first = InventoryRevision(review_id=uuid4(), revision=1, author_id=AUTHOR, recommendation=rec)
    other = first.model_copy(update={"review_id": uuid4()})
    assert digest(first) != digest(other)
    with pytest.raises(InventoryConflictError):
        approve_inventory(approver, grant(approver, "approver"), other, digest(first))


def test_prepared_notebook_is_parseable_unexecuted_source() -> None:
    notebook = json.loads((ROOT.parents[1] / "infra/fabric/inventory-trial.ipynb").read_text())
    assert notebook["nbformat"] == 4
    code_cells = [c for c in notebook["cells"] if c["cell_type"] == "code"]
    assert "parameters" in code_cells[0]["metadata"]["tags"]
    for cell in code_cells:
        assert cell["execution_count"] is None
        assert cell["outputs"] == []
        compile("".join(cell["source"]), "inventory-trial.ipynb", "exec")
