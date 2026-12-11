"""Synthetic batch validation and correction semantics, shared with the Fabric notebook.

Sales events are additive across event IDs, never inventory snapshots. Snapshot measures are
point-in-time values keyed by SKU/site/date and must not be summed over dates.
"""

from datetime import date
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, ValidationError, model_validator

from evidenceguard_domain._base import DomainModel
from evidenceguard_domain.inventory import Identifier, Units, digest


class InventoryFact(DomainModel):
    source_id: Identifier
    source_version: Annotated[int, Field(strict=True, ge=1)]
    kind: Literal["sale", "snapshot"]
    event_id: Identifier
    sku: Identifier
    site: Identifier
    day: date
    units: Units

    @property
    def key(self) -> tuple[str, ...]:
        if self.kind == "sale":
            return (self.kind, self.source_id, self.event_id)
        return (self.kind, self.sku, self.site, self.day.isoformat())


class Quarantine(DomainModel):
    row_no: int
    reason: Literal["invalid_schema", "conflicting_key"]


class BatchResult(DomainModel):
    batch_id: Identifier
    raw_sha256: str
    accepted: tuple[InventoryFact, ...]
    quarantine: tuple[Quarantine, ...]

    @model_validator(mode="after")
    def unique(self) -> Self:
        if len({f.key for f in self.accepted}) != len(self.accepted):
            raise ValueError("duplicate_key")
        return self


class RawBatch(DomainModel):
    """Raw bytes retained as a string in this local fixture; never logged by ingestion."""

    batch_id: Identifier
    content: Annotated[str, StringConstraints(strip_whitespace=False)] = Field(repr=False)


def validate_batch(batch: RawBatch) -> BatchResult:
    """NDJSON input; quarantine reason/ordinal only, so payloads cannot leak in diagnostics."""
    import hashlib

    accepted: dict[tuple[str, ...], InventoryFact] = {}
    accepted_rows: dict[tuple[str, ...], list[int]] = {}
    bad: list[Quarantine] = []
    conflicting: set[tuple[str, ...]] = set()
    for n, line in enumerate(batch.content.splitlines(), start=1):
        try:
            fact = InventoryFact.model_validate_json(line)
        except ValidationError:
            bad.append(Quarantine(row_no=n, reason="invalid_schema"))
            continue
        if fact.key in conflicting or (fact.key in accepted and accepted[fact.key] != fact):
            conflicting.add(fact.key)
            accepted.pop(fact.key, None)
            bad.extend(
                Quarantine(row_no=row_no, reason="conflicting_key")
                for row_no in accepted_rows.pop(fact.key, ())
            )
            bad.append(Quarantine(row_no=n, reason="conflicting_key"))
        else:
            accepted[fact.key] = fact
            accepted_rows.setdefault(fact.key, []).append(n)
    return BatchResult(
        batch_id=batch.batch_id,
        raw_sha256=hashlib.sha256(batch.content.encode()).hexdigest(),
        accepted=tuple(sorted(accepted.values(), key=lambda f: f.key)),
        quarantine=tuple(sorted(bad, key=lambda q: q.row_no)),
    )


def merge_facts(
    existing: tuple[InventoryFact, ...], incoming: tuple[InventoryFact, ...]
) -> tuple[InventoryFact, ...]:
    """Copy then merge: any conflict leaves caller's prior immutable state untouched.

    Same source key/version with differing bytes fails the batch. Higher versions replace;
    lower versions are historical replay and cannot revert a correction.
    Conflicts are checked across all supplied versions before choosing the latest. Prior
    historical versions absent from existing cannot be checked without a retained history.
    """
    result: dict[tuple[str, ...], InventoryFact] = {}
    versions: dict[tuple[tuple[str, ...], int], InventoryFact] = {}
    for fact in (*existing, *incoming):
        version_key = (fact.key, fact.source_version)
        seen = versions.get(version_key)
        if seen is not None and digest(fact) != digest(seen):
            raise ValueError("conflicting_source_version")
        versions[version_key] = fact
        previous = result.get(fact.key)
        if previous is None or fact.source_version > previous.source_version:
            result[fact.key] = fact
    return tuple(sorted(result.values(), key=lambda f: f.key))
