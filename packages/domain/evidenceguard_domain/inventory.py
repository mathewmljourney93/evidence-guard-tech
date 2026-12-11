"""Versioned inventory handoff and pure local policy; no authentication, storage or I/O.

Trusted callers supply ActorContext and current grants. This module cannot establish Entra
identity or source freshness. It must not be exposed directly as an authentication boundary.
"""

import hashlib
import json
from datetime import date, datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from evidenceguard_domain._base import DomainModel
from evidenceguard_domain.context import ActorContext, Role

Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Units = Annotated[int, Field(strict=True, ge=0, le=10_000_000)]


def digest(value: DomainModel) -> str:
    return hashlib.sha256(
        json.dumps(value.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class InventoryDeniedError(Exception):
    def __init__(self) -> None:
        super().__init__("inventory_access_denied")


class InventoryConflictError(Exception):
    def __init__(self) -> None:
        super().__init__("inventory_revision_or_freshness_conflict")


class SourceRef(DomainModel):
    source_id: Identifier
    version: Identifier
    sha256: Digest
    restricted: bool


class DependencyPath(DomainModel):
    supplier: Identifier
    component: Identifier
    sku: Identifier
    site: Identifier
    edge_source_ids: tuple[Identifier, Identifier, Identifier]


class Prediction(DomainModel):
    day: date
    units: Units


class Recommendation(DomainModel):
    schema_version: Literal["evidenceguard.inventory-handoff.v1"] = (
        "evidenceguard.inventory-handoff.v1"
    )
    tenant_id: UUID
    sku: Identifier
    site: Identifier
    as_of: date
    authority_version: Identifier
    proof: Literal["local", "fabric"]
    pipeline_run_id: Identifier
    dataset_version: Identifier
    forecast_run_id: Identifier
    model_version: Identifier
    training_cutoff: date
    predictions: tuple[Prediction, ...] = Field(min_length=1, max_length=365)
    on_hand: Units
    on_order: Units
    allocated: Units
    buffer: Units
    lead_days: Annotated[int, Field(strict=True, ge=1, le=365)]
    rule_version: Literal["lead-demand-plus-buffer-v1"] = "lead-demand-plus-buffer-v1"
    quantity: Units
    graph_run_id: Identifier
    graph_paths: tuple[DependencyPath, ...] = Field(min_length=1, max_length=100)
    sources: tuple[SourceRef, ...] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        from datetime import timedelta

        if self.training_cutoff > self.as_of:
            raise ValueError("future_training_cutoff")
        if len(self.predictions) != self.lead_days or tuple(p.day for p in self.predictions) != (
            tuple(self.as_of + timedelta(days=n + 1) for n in range(self.lead_days))
        ):
            raise ValueError("prediction_horizon_mismatch")
        if self.quantity != self.expected_quantity:
            raise ValueError("quantity_mismatch")
        if any(p.sku != self.sku or p.site != self.site for p in self.graph_paths):
            raise ValueError("graph_scope_mismatch")
        ids = tuple(s.source_id for s in self.sources)
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate_source")
        if any(edge not in ids for p in self.graph_paths for edge in p.edge_source_ids):
            raise ValueError("unbound_graph_source")
        return self

    @property
    def expected_quantity(self) -> int:
        stock_position = self.on_hand + self.on_order - self.allocated
        return max(0, sum(p.units for p in self.predictions) + self.buffer - stock_position)


class InventoryGrant(DomainModel):
    """Current server-side grants, not values accepted from a request body."""

    tenant_id: UUID
    actor_id: UUID
    duties: tuple[Literal["planner", "steward", "approver"], ...]
    restricted_sources: tuple[Identifier, ...] = ()


def require_access(actor: ActorContext, grant: InventoryGrant, tenant: UUID) -> None:
    if (
        actor.tenant_id != tenant
        or grant.tenant_id != tenant
        or grant.actor_id != actor.actor_id
        or actor.role == Role.ADMIN
        or not grant.duties
    ):
        raise InventoryDeniedError()


def authorised_sources(
    actor: ActorContext, grant: InventoryGrant, recommendation: Recommendation
) -> tuple[SourceRef, ...]:
    require_access(actor, grant, recommendation.tenant_id)
    return tuple(
        s
        for s in recommendation.sources
        if not s.restricted
        or ("steward" in grant.duties and s.source_id in grant.restricted_sources)
    )


def require_source(
    actor: ActorContext, grant: InventoryGrant, recommendation: Recommendation, source_id: str
) -> None:
    """Call before fetching any source body. Unknown and inaccessible IDs are identical."""
    if source_id not in {s.source_id for s in authorised_sources(actor, grant, recommendation)}:
        raise InventoryDeniedError()


class NumericClaim(DomainModel):
    field: Literal["quantity", "lead_days", "on_hand", "on_order", "allocated", "buffer"]
    value: Units
    source_id: Identifier


class AdvisoryDraft(DomainModel):
    """Closed numeric explanation. No unchecked narrative or model-selected quantity."""

    recommendation_sha256: Digest
    claims: tuple[NumericClaim, ...] = Field(min_length=1, max_length=6)


def verify_draft(
    actor: ActorContext, grant: InventoryGrant, recommendation: Recommendation, draft: AdvisoryDraft
) -> None:
    allowed = {s.source_id for s in authorised_sources(actor, grant, recommendation)}
    if draft.recommendation_sha256 != digest(recommendation):
        raise InventoryConflictError()
    fields = tuple(c.field for c in draft.claims)
    if len(set(fields)) != len(fields):
        raise InventoryConflictError()
    for claim in draft.claims:
        if claim.source_id not in allowed:
            raise InventoryDeniedError()
        # v1 claims must cite the curated recommendation, not an unrelated accessible source.
        if claim.source_id != "curated-recommendation" or claim.value != getattr(
            recommendation, claim.field
        ):
            raise InventoryConflictError()


class InventoryRevision(DomainModel):
    review_id: UUID
    revision: Annotated[int, Field(strict=True, ge=1)]
    author_id: UUID
    recommendation: Recommendation


class InventoryApproval(DomainModel):
    revision: Annotated[int, Field(strict=True, ge=1)]
    revision_sha256: Digest
    approver_id: UUID


def approve_inventory(
    actor: ActorContext, grant: InventoryGrant, revision: InventoryRevision, expected_sha256: str
) -> InventoryApproval:
    require_access(actor, grant, revision.recommendation.tenant_id)
    if actor.role != Role.APPROVER or "approver" not in grant.duties:
        raise InventoryDeniedError()
    if actor.actor_id == revision.author_id or expected_sha256 != digest(revision):
        raise InventoryConflictError()
    return InventoryApproval(
        revision=revision.revision, revision_sha256=digest(revision), approver_id=actor.actor_id
    )


class FreshnessObservation(DomainModel):
    """Local observation only; deployed export requires a conditional authority release."""

    authority_version: Identifier
    recommendation_sha256: Digest
    observed_at: datetime
    valid_until: datetime

    @model_validator(mode="after")
    def times(self) -> Self:
        if (
            self.observed_at.utcoffset() is None
            or self.valid_until.utcoffset() is None
            or self.valid_until < self.observed_at
        ):
            raise ValueError("invalid_freshness_times")
        return self


def export_inventory(
    actor: ActorContext,
    grant: InventoryGrant,
    revision: InventoryRevision,
    approval: InventoryApproval,
    approver: ActorContext,
    approver_grant: InventoryGrant,
    observation: FreshnessObservation | None,
    now: datetime,
) -> bytes:
    """Local policy exercise only. Does not claim atomicity with a changing remote source."""
    require_access(actor, grant, revision.recommendation.tenant_id)
    # Recheck approver's current role and grants, not only the historical decision.
    current = approve_inventory(approver, approver_grant, revision, digest(revision))
    if current != approval:
        raise InventoryConflictError()
    rec = revision.recommendation
    if (
        observation is None
        or now.utcoffset() is None
        or not observation.observed_at <= now <= observation.valid_until
        or observation.authority_version != rec.authority_version
        or observation.recommendation_sha256 != digest(rec)
    ):
        raise InventoryConflictError()
    # Export is a planner-safe release, not a dump of restricted source IDs or graph evidence.
    return json.dumps(
        {
            "schema": "evidenceguard.inventory-release.v1",
            "sku": rec.sku,
            "site": rec.site,
            "quantity": rec.quantity,
            "revision": revision.revision,
            "revision_sha256": digest(revision),
            "approver_id": str(approval.approver_id),
            "advisory_only": True,
        },
        sort_keys=True,
    ).encode()
