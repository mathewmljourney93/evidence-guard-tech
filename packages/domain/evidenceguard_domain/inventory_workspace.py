"""Synthetic inventory workspace inputs and reproducible analytical computation."""

import hashlib
import json
from datetime import date, timedelta
from itertools import pairwise
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, FiniteFloat, model_validator

from evidenceguard_domain._base import DomainModel
from evidenceguard_domain.inventory import (
    AdvisoryDraft,
    DependencyPath,
    Digest,
    Identifier,
    InventoryRevision,
    Prediction,
    Recommendation,
    SourceRef,
    Units,
    digest,
)
from evidenceguard_domain.inventory_data import Quarantine, RawBatch, validate_batch
from evidenceguard_domain.inventory_forecast import DailyDemand, backtest, forecast

PRODUCTS = (
    ("Ridge Weather Jacket", "Outerwear", "Northstar Textiles", "Coated shell fabric"),
    ("Everyday Cotton Tee", "Essentials", "Eastbank Mills", "Organic cotton jersey"),
    ("Alpine Quarter Zip", "Layers", "Summit Knitworks", "Recycled fleece"),
    ("Transit Overshirt", "Outerwear", "Harbour Weaving", "Cotton twill"),
    ("Meridian Base Layer", "Layers", "Northstar Textiles", "Merino blend"),
    ("Field Cargo Trouser", "Essentials", "Eastbank Mills", "Ripstop cotton"),
    ("Drift Insulated Vest", "Outerwear", "Summit Knitworks", "Recycled insulation"),
    ("Waypoint Trail Cap", "Accessories", "Harbour Weaving", "Lightweight canvas"),
    ("Core Rib Beanie", "Accessories", "Harbour Weaving", "Ribbed wool"),
    ("Contour Crew Sweat", "Layers", "Eastbank Mills", "Brushed cotton"),
    ("Range Utility Short", "Essentials", "Summit Knitworks", "Stretch woven"),
    ("Pace Running Shell", "Outerwear", "Harbour Weaving", "Technical nylon"),
)
SITES = (("SITE-A", "Manchester DC"), ("SITE-B", "Bristol Hub"), ("SITE-C", "Leeds DC"))


class InventoryInput(DomainModel):
    sku: Identifier
    site: Identifier
    product_name: Annotated[str, Field(min_length=1, max_length=120)]
    category: Annotated[str, Field(min_length=1, max_length=80)]
    site_name: Annotated[str, Field(min_length=1, max_length=120)]
    supplier_id: Identifier
    supplier_name: Annotated[str, Field(min_length=1, max_length=120)]
    component_name: Annotated[str, Field(min_length=1, max_length=120)]
    source_version: Annotated[int, Field(strict=True, ge=1)]
    lead_days: Annotated[int, Field(strict=True, ge=1, le=90)]
    on_hand: Units
    on_order: Units = 0
    allocated: Units = 0
    buffer: Units = 5
    sales: tuple[Prediction, ...] = Field(min_length=35, max_length=730)
    invalid_fixture_row: bool = False

    @model_validator(mode="after")
    def daily_grain(self) -> Self:
        for earlier, later in pairwise(self.sales):
            if later.day != earlier.day + timedelta(days=1):
                raise ValueError("sales_must_be_contiguous_daily")
        return self

    def raw_batch(self) -> RawBatch:
        records = [
            {
                "source_id": "sales-feed",
                "source_version": self.source_version,
                "kind": "sale",
                "event_id": f"{self.sku}-{self.site}-{p.day.isoformat()}",
                "sku": self.sku,
                "site": self.site,
                "day": p.day.isoformat(),
                "units": p.units,
            }
            for p in self.sales
        ]
        records.append(
            {
                "source_id": "stock-feed",
                "source_version": self.source_version,
                "kind": "snapshot",
                "event_id": f"{self.sku}-{self.site}-stock",
                "sku": self.sku,
                "site": self.site,
                "day": self.sales[-1].day.isoformat(),
                "units": self.on_hand,
            }
        )
        if self.invalid_fixture_row:
            records.append(dict(records[0], event_id="invalid-negative-sale", units=-9))
        return RawBatch(
            batch_id=f"{self.sku}-{self.site}-v{self.source_version}",
            content="\n".join(json.dumps(r, sort_keys=True) for r in records) + "\n",
        )


def synthetic_inputs() -> tuple[InventoryInput, ...]:
    result = []
    for i, (name, category, supplier, component) in enumerate(PRODUCTS):
        site, site_name = SITES[i % 3]
        result.append(
            InventoryInput(
                sku=f"SKU-{chr(65 + i)}",
                site=site,
                product_name=name,
                category=category,
                site_name=site_name,
                supplier_id=f"SUP-{chr(65 + (3 if i == 8 else i % 4))}",
                supplier_name=supplier,
                component_name=component,
                source_version=1,
                lead_days=7 if i == 0 else (7, 10, 14)[i % 3],
                on_hand=20 if i == 0 else (35, 90, 220, 145)[i % 4],
                on_order=0 if i == 0 else (0, 15, 20)[i % 3],
                allocated=0 if i == 0 else i % 6,
                buffer=5 if i == 0 else 8 + i % 5,
                sales=tuple(
                    Prediction(
                        day=date(2026, 8, 1) + timedelta(days=d),
                        units=(5, 6, 7, 8, 9, 4, 3)[d % 7] + d // 14 + i % 5,
                    )
                    for d in range(70)
                ),
                invalid_fixture_row=i == 0,
            )
        )
    return tuple(result)


def daily_demand_digest(points: tuple[Prediction, ...]) -> str:
    return hashlib.sha256(
        json.dumps([(p.day.isoformat(), p.units) for p in points], separators=(",", ":")).encode()
    ).hexdigest()


def compute_recommendation(
    tenant_id: UUID, inputs: InventoryInput, generation: int, pipeline_run_id: str
) -> tuple[Recommendation, dict[str, object]]:
    raw = inputs.raw_batch()
    batch = validate_batch(raw)
    sales = sorted((f for f in batch.accepted if f.kind == "sale"), key=lambda f: f.day)
    history = tuple(DailyDemand(f.day, f.units) for f in sales)
    metrics = backtest(history)
    cutoff = history[-1].day
    predictions = tuple(
        Prediction(day=cutoff + timedelta(days=n + 1), units=units)
        for n, units in enumerate(forecast(history, cutoff, inputs.lead_days, metrics.selected))
    )
    source_sha = digest(inputs)
    edges = (f"{inputs.sku}-supply", f"{inputs.sku}-component", f"{inputs.sku}-site")
    path = DependencyPath(
        supplier=inputs.supplier_id,
        component=f"COMP-{inputs.sku}",
        sku=inputs.sku,
        site=inputs.site,
        edge_source_ids=edges,
    )
    refs = (
        SourceRef(
            source_id="daily-demand",
            version=str(inputs.source_version),
            sha256=daily_demand_digest(inputs.sales),
            restricted=False,
        ),
        SourceRef(
            source_id="curated-recommendation",
            version=str(generation),
            sha256=source_sha,
            restricted=False,
        ),
        SourceRef(
            source_id="sales-batch",
            version=str(inputs.source_version),
            sha256=batch.raw_sha256,
            restricted=False,
        ),
        SourceRef(
            source_id="supplier-record",
            version=str(inputs.source_version),
            sha256=source_sha,
            restricted=True,
        ),
        *(
            SourceRef(
                source_id=edge,
                version=str(inputs.source_version),
                sha256=source_sha,
                restricted=True,
            )
            for edge in edges
        ),
    )
    recommendation = Recommendation(
        tenant_id=tenant_id,
        sku=inputs.sku,
        site=inputs.site,
        as_of=cutoff,
        authority_version=f"generation-{generation}",
        proof="local",
        pipeline_run_id=pipeline_run_id,
        dataset_version=source_sha,
        forecast_run_id=f"forecast-{pipeline_run_id}",
        model_version=metrics.selected,
        training_cutoff=cutoff,
        predictions=predictions,
        on_hand=inputs.on_hand,
        on_order=inputs.on_order,
        allocated=inputs.allocated,
        buffer=inputs.buffer,
        lead_days=inputs.lead_days,
        quantity=max(
            0,
            sum(p.units for p in predictions)
            + inputs.buffer
            - (inputs.on_hand + inputs.on_order - inputs.allocated),
        ),
        graph_run_id=f"local-graph-{generation}",
        graph_paths=(path,),
        sources=refs,
    )
    quality: dict[str, object] = {
        "accepted": len(batch.accepted),
        "quarantined": len(batch.quarantine),
        "quarantine": [q.model_dump() for q in batch.quarantine],
        "raw_sha256": batch.raw_sha256,
        "dataset_sha256": source_sha,
        "baseline_mae": float(metrics.baseline_mae),
        "candidate_mae": float(metrics.candidate_mae),
        "baseline_uncovered_units": metrics.baseline_uncovered_units,
        "candidate_uncovered_units": metrics.candidate_uncovered_units,
        "folds": metrics.folds,
        "selected_model": metrics.selected,
        "raw_bytes": len(raw.content.encode()),
        "predictions_sha256": hashlib.sha256(
            json.dumps([p.model_dump(mode="json") for p in predictions], sort_keys=True).encode()
        ).hexdigest(),
    }
    return recommendation, quality


class InventoryReviewEnvelope(DomainModel):
    """Application revision format: approval binds analytics, advisory and quality together."""

    schema_version: Literal["evidenceguard.inventory-review.v1"] = (
        "evidenceguard.inventory-review.v1"
    )
    revision: InventoryRevision
    advisory: AdvisoryDraft
    explanation_provider: Identifier
    explanation_model: Identifier
    quality_sha256: Digest

    @model_validator(mode="after")
    def verified_claims(self) -> Self:
        rec = self.revision.recommendation
        validate_source_policy(rec)
        if self.advisory.recommendation_sha256 != digest(rec):
            raise ValueError("advisory_revision_mismatch")
        fields = set()
        for claim in self.advisory.claims:
            if (
                claim.field in fields
                or claim.source_id != "curated-recommendation"
                or claim.value != getattr(rec, claim.field)
            ):
                raise ValueError("invalid_numeric_advisory")
            fields.add(claim.field)
        return self


PUBLIC_SOURCE_IDS = frozenset(
    {"curated-recommendation", "sales-batch", "daily-demand", "model-evaluation"}
)


def validate_source_policy(recommendation: Recommendation) -> None:
    """Classification is owned by the application catalog, never an imported flag."""
    for source in recommendation.sources:
        if source.restricted != (source.source_id not in PUBLIC_SOURCE_IDS):
            raise ValueError("source_classification_mismatch")


def prediction_digest(predictions: tuple[Prediction, ...]) -> str:
    return hashlib.sha256(
        json.dumps(
            [p.model_dump(mode="json") for p in predictions], sort_keys=True, separators=(",", ":")
        ).encode()
    ).hexdigest()


class InventoryForecastQuality(DomainModel):
    dataset_version: Digest
    forecast_run_id: Identifier
    selected_model: Identifier
    training_cutoff: date
    baseline_mae: Annotated[FiniteFloat, Field(ge=0)]
    candidate_mae: Annotated[FiniteFloat, Field(ge=0)]
    baseline_uncovered_units: Units
    candidate_uncovered_units: Units
    folds: Annotated[int, Field(strict=True, ge=1, le=1000)]
    accepted: Annotated[int, Field(strict=True, ge=0)]
    quarantined: Annotated[int, Field(strict=True, ge=0)]
    raw_sha256: Digest
    raw_bytes: Annotated[int, Field(strict=True, ge=0)]
    predictions_sha256: Digest
    quarantine: tuple[Quarantine, ...] = ()
    registered_model_name: Identifier | None = None
    registered_model_version: Identifier | None = None


class InventoryAnalyticalHandoff(DomainModel):
    schema_version: Literal["evidenceguard.inventory-analytical-handoff.v1"] = (
        "evidenceguard.inventory-analytical-handoff.v1"
    )
    recommendation: Recommendation
    quality: InventoryForecastQuality

    @model_validator(mode="after")
    def bind_analytics(self) -> Self:
        rec, q = self.recommendation, self.quality
        validate_source_policy(rec)
        if (
            q.dataset_version != rec.dataset_version
            or q.forecast_run_id != rec.forecast_run_id
            or q.selected_model != rec.model_version
            or q.training_cutoff != rec.training_cutoff
            or q.predictions_sha256 != prediction_digest(rec.predictions)
            or q.quarantined != len(q.quarantine)
        ):
            raise ValueError("analytics_manifest_mismatch")
        if not any(
            s.source_id == "model-evaluation" and s.sha256 == digest(q) for s in rec.sources
        ):
            raise ValueError("unbound_quality_manifest")
        return self
