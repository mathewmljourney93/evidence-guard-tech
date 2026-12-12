"""PostgreSQL inventory review state and authoritative publication coordinator.

The case row serialises source registration, publication, approval and export. Immutable source
manifests and revision history are retained. All callers must publish source changes through
this coordinator; remote storage edited outside that contract cannot grant a fresh release.
"""

import hashlib
import json
import secrets
from collections.abc import Mapping
from datetime import datetime
from importlib.resources import files
from typing import Any
from uuid import UUID, uuid4, uuid5

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import (
    AdvisoryDraft,
    InventoryApproval,
    InventoryConflictError,
    InventoryDeniedError,
    InventoryGrant,
    InventoryRevision,
    Recommendation,
    approve_inventory,
    authorised_sources,
    digest,
    require_access,
    require_source,
)
from evidenceguard_domain.inventory_workspace import (
    InventoryAnalyticalHandoff,
    InventoryInput,
    InventoryReviewEnvelope,
    daily_demand_digest,
    synthetic_inputs,
    validate_source_policy,
)
from evidenceguard_domain.jobs import JobPayload
from evidenceguard_persistence.accounts import DatabaseAdminStore, demo_tenant_id, demo_user_id
from evidenceguard_persistence.db import transaction
from evidenceguard_persistence.jobs import FencedSession, enqueue
from evidenceguard_persistence.models import UserRole

Executor = Session | FencedSession
NAMESPACE = UUID("6279e9a8-3786-48a8-ad11-7caa6b560994")
KIND = "inventory_recompute"
DEMO_SLUG = "northline-trading"
PERSONAS = {
    "planner": (demo_user_id(DEMO_SLUG, UserRole.REVIEWER), "Alex Morgan", Role.REVIEWER),
    "steward": (uuid5(NAMESPACE, "steward"), "Sam Rivera", Role.REVIEWER),
    "approver": (demo_user_id(DEMO_SLUG, UserRole.APPROVER), "Jordan Lee", Role.APPROVER),
}


def migrate_inventory(session_factory: sessionmaker[Session]) -> None:
    with transaction(session_factory) as session:
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext('evidenceguard.inventory.migrate'))")
        )
        exists = session.execute(
            text("SELECT to_regclass('inventory.schema_version')")
        ).scalar_one()
        version = (
            0
            if exists is None
            else session.execute(
                text("SELECT max(version) FROM inventory.schema_version")
            ).scalar_one()
        )
        for n in range(int(version or 0) + 1, 4):
            sql = (
                files("evidenceguard_persistence")
                .joinpath(f"inventory_migrations/{n:04}.sql")
                .read_text()
            )
            session.execute(text(sql))


def _one(session: Executor, statement: str, params: Mapping[str, Any]) -> Mapping[str, Any]:
    row = session.execute(text(statement), dict(params)).mappings().one_or_none()
    if row is None:
        raise InventoryDeniedError()
    return dict(row)


def current_grant(session: Executor, actor: ActorContext, *, lock: bool = False) -> InventoryGrant:
    suffix = " FOR SHARE OF g,u" if lock else ""
    row = _one(
        session,
        """
        SELECT g.duties,g.restricted_sources,g.enabled,u.role FROM inventory.grants g JOIN
        public.users u ON u.tenant_id=g.tenant_id AND u.id=g.actor_id WHERE
        g.tenant_id=:tenant AND g.actor_id=:actor
        """
        + suffix,
        {"tenant": actor.tenant_id, "actor": actor.actor_id},
    )
    if not row["enabled"] or row["role"] != actor.role.value:
        raise InventoryDeniedError()
    grant = InventoryGrant(
        tenant_id=actor.tenant_id,
        actor_id=actor.actor_id,
        duties=tuple(row["duties"]),
        restricted_sources=tuple(row["restricted_sources"]),
    )
    require_access(actor, grant, actor.tenant_id)
    return grant


def _case(
    session: Executor, actor: ActorContext, case_id: UUID, *, lock: bool = False
) -> Mapping[str, Any]:
    return _one(
        session,
        "SELECT tenant_id,id,sku,site,product_name,category,site_name,generation,"
        "published_generation,current_revision,input_sha256,fresh_until,created_at,updated_at,"
        "(input_payload::jsonb->>'source_version')::int AS source_version "
        "FROM inventory.cases WHERE tenant_id=:tenant AND id=:case"
        + (" FOR UPDATE" if lock else ""),
        {"tenant": actor.tenant_id, "case": case_id},
    )


def _event(
    session: Executor,
    actor: ActorContext,
    case_id: UUID,
    event: str,
    revision: int | None = None,
    sha: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    session.execute(
        text("""
        INSERT INTO
        inventory.audit(tenant_id,case_id,actor_id,event,revision,sha256,details)
        VALUES(:tenant,:case,:actor,:event,:revision,:sha,CAST(:details AS jsonb))
        """),
        {
            "tenant": actor.tenant_id,
            "case": case_id,
            "actor": actor.actor_id,
            "event": event,
            "revision": revision,
            "sha": sha,
            "details": json.dumps(dict(details or {})),
        },
    )


def seed_workspace(session_factory: sessionmaker[Session]) -> tuple[UUID, ...]:
    DatabaseAdminStore(session_factory).seed_demo()
    tenant = demo_tenant_id(DEMO_SLUG)
    with transaction(session_factory) as session:
        session.execute(
            text(
                "INSERT INTO public.tenants(id,slug,name) "
                "VALUES(:id,:slug,:name) ON CONFLICT DO NOTHING"
            ),
            {"id": tenant, "slug": DEMO_SLUG, "name": "Northline Trading (synthetic workspace)"},
        )
        actual = session.execute(
            text("SELECT id FROM public.tenants WHERE slug=:slug"), {"slug": DEMO_SLUG}
        ).scalar_one()
        if actual != tenant:
            raise InventoryConflictError()
        for duty, (actor_id, _name, role) in PERSONAS.items():
            session.execute(
                text("""
        INSERT INTO public.users(id,tenant_id,role) VALUES(:id,:tenant,:role) ON CONFLICT
        DO NOTHING
        """),
                {"id": actor_id, "tenant": tenant, "role": role.value},
            )
            session.execute(
                text("""
        INSERT INTO inventory.grants(tenant_id,actor_id,duties,restricted_sources)
        VALUES(:tenant,:actor,:duties,:sources) ON CONFLICT DO NOTHING
        """),
                {
                    "tenant": tenant,
                    "actor": actor_id,
                    "duties": [duty],
                    "sources": ["supplier-record"] if duty == "steward" else [],
                },
            )
        planner = ActorContext(
            tenant_id=tenant, actor_id=PERSONAS["planner"][0], role=Role.REVIEWER
        )
        ids = []
        for inputs in synthetic_inputs():
            case_id = uuid5(NAMESPACE, f"{tenant}:{inputs.sku}:{inputs.site}")
            ids.append(case_id)
            exists = session.execute(
                text("SELECT 1 FROM inventory.cases WHERE tenant_id=:t AND id=:id"),
                {"t": tenant, "id": case_id},
            ).first()
            if exists:
                continue
            session.execute(
                text("""
        INSERT INTO inventory.cases(tenant_id,id,sku,site,product_name,
        category,site_name,generation,input_payload,input_sha256)
        VALUES(:t,:id,:sku,:site,:name,:category,:site_name,1,:body,:sha)
        """),
                {
                    "t": tenant,
                    "id": case_id,
                    "sku": inputs.sku,
                    "site": inputs.site,
                    "name": inputs.product_name,
                    "category": inputs.category,
                    "site_name": inputs.site_name,
                    "body": inputs.model_dump_json(),
                    "sha": digest(inputs),
                },
            )
            _enqueue_import(
                session,
                planner,
                case_id,
                inputs,
                1,
                uuid5(NAMESPACE, f"seed:{case_id}"),
                digest(inputs),
                None,
            )
        return tuple(ids)


def _enqueue_import(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    inputs: InventoryInput,
    generation: int,
    request_id: UUID,
    request_sha: str,
    handoff: InventoryAnalyticalHandoff | None,
) -> dict[str, Any]:
    import_id = uuid4()
    job = enqueue(
        session,
        actor,
        kind=KIND,
        idempotency_key=str(import_id),
        payload=JobPayload.from_mapping({"import_id": str(import_id)}),
    )
    session.execute(
        text("""
        INSERT INTO inventory.imports(tenant_id,id,case_id,generation,author_id,
        request_id,request_sha256,input_sha256,input_payload,handoff_payload,job_id)
        VALUES(:t,:id,:case,:gen,:author,:request,:request_sha,:sha,:body,:handoff,:job)
        """),
        {
            "t": actor.tenant_id,
            "id": import_id,
            "case": case_id,
            "gen": generation,
            "author": actor.actor_id,
            "request": request_id,
            "request_sha": request_sha,
            "sha": digest(inputs),
            "body": inputs.model_dump_json(),
            "handoff": None if handoff is None else handoff.model_dump_json(),
            "job": job.id,
        },
    )
    _event(
        session,
        actor,
        case_id,
        "source_registered",
        details={"generation": generation, "job_id": str(job.id)},
    )
    return {"case_id": str(case_id), "job_id": str(job.id), "generation": generation}


def register_source(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    *,
    inputs: InventoryInput,
    expected_generation: int,
    request_id: UUID,
    handoff: InventoryAnalyticalHandoff | None = None,
    allow_planner: bool = False,
) -> dict[str, Any]:
    current_grant(session, actor)
    row = _case(session, actor, case_id, lock=True)
    grant = current_grant(session, actor, lock=True)
    if "steward" not in grant.duties and not (allow_planner and "planner" in grant.duties):
        raise InventoryDeniedError()
    request_sha = hashlib.sha256(
        json.dumps(
            {
                "case": str(case_id),
                "input": digest(inputs),
                "expected": expected_generation,
                "handoff": None if handoff is None else digest(handoff),
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    existing = (
        session.execute(
            text("""
        SELECT case_id,job_id,generation,request_sha256 FROM inventory.imports WHERE
        tenant_id=:t AND request_id=:request
        """),
            {"t": actor.tenant_id, "request": request_id},
        )
        .mappings()
        .one_or_none()
    )
    if existing:
        if existing["request_sha256"] != request_sha:
            raise InventoryConflictError()
        return {
            "case_id": str(existing["case_id"]),
            "job_id": str(existing["job_id"]),
            "generation": existing["generation"],
        }
    if (
        row["generation"] != expected_generation
        or inputs.sku != row["sku"]
        or inputs.site != row["site"]
    ):
        raise InventoryConflictError()
    reserved = (
        session.execute(
            text(
                "SELECT input_sha256 FROM inventory.source_reservations "
                "WHERE tenant_id=:t AND case_id=:case AND generation=:g"
            ),
            {"t": actor.tenant_id, "case": case_id, "g": expected_generation},
        )
        .mappings()
        .one_or_none()
    )
    completing_reservation = (
        handoff is not None
        and reserved is not None
        and row["published_generation"] != expected_generation
    )
    if handoff is not None and not completing_reservation:
        raise InventoryConflictError()
    if handoff is not None:
        try:
            validate_source_policy(handoff.recommendation)
        except ValueError:
            raise InventoryConflictError() from None
    if completing_reservation:
        if reserved is None or handoff is None:
            raise InventoryConflictError()
        if (
            reserved["input_sha256"] != digest(inputs)
            or inputs.source_version != row["source_version"]
        ):
            raise InventoryConflictError()
        published_import = (
            session.execute(
                text(
                    "SELECT job_id,handoff_payload FROM inventory.imports "
                    "WHERE tenant_id=:t AND case_id=:case AND generation=:g"
                ),
                {"t": actor.tenant_id, "case": case_id, "g": expected_generation},
            )
            .mappings()
            .one_or_none()
        )
        if published_import:
            if published_import["handoff_payload"] != handoff.model_dump_json():
                raise InventoryConflictError()
            return {
                "case_id": str(case_id),
                "job_id": str(published_import["job_id"]),
                "generation": expected_generation,
            }
    elif inputs.source_version <= row["source_version"]:
        raise InventoryConflictError()
    if handoff is not None and (
        handoff.recommendation.proof != "fabric"
        or handoff.recommendation.tenant_id != actor.tenant_id
        or handoff.recommendation.sku != inputs.sku
        or handoff.recommendation.site != inputs.site
        or handoff.recommendation.on_hand != inputs.on_hand
        or handoff.recommendation.on_order != inputs.on_order
        or handoff.recommendation.allocated != inputs.allocated
        or handoff.recommendation.lead_days != inputs.lead_days
        or handoff.recommendation.buffer != inputs.buffer
        or handoff.recommendation.as_of != inputs.sales[-1].day
    ):
        raise InventoryConflictError()
    if handoff is not None and not any(
        source.source_id == "daily-demand" and source.sha256 == daily_demand_digest(inputs.sales)
        for source in handoff.recommendation.sources
    ):
        raise InventoryConflictError()
    generation = expected_generation if completing_reservation else expected_generation + 1
    session.execute(
        text("""
        UPDATE inventory.cases SET generation=:g,input_payload=:body,
        input_sha256=:sha,fresh_until=NULL,updated_at=clock_timestamp() WHERE tenant_id=:t
        AND id=:id
        """),
        {
            "g": generation,
            "body": inputs.model_dump_json(),
            "sha": digest(inputs),
            "t": actor.tenant_id,
            "id": case_id,
        },
    )
    return _enqueue_import(
        session, actor, case_id, inputs, generation, request_id, request_sha, handoff
    )


def load_import(session: Executor, tenant_id: UUID, import_id: UUID) -> Mapping[str, Any]:
    return _one(
        session,
        "SELECT * FROM inventory.imports WHERE tenant_id=:t AND id=:id",
        {"t": tenant_id, "id": import_id},
    )


def publish_revision(
    session: FencedSession,
    *,
    tenant_id: UUID,
    import_id: UUID,
    recommendation: Recommendation,
    quality: Mapping[str, Any],
    advisory: Mapping[str, Any],
) -> None:
    imported = load_import(session, tenant_id, import_id)
    actor = ActorContext(tenant_id=tenant_id, actor_id=imported["author_id"], role=Role.REVIEWER)
    row = _case(session, actor, imported["case_id"], lock=True)
    if (
        row["generation"] != imported["generation"]
        or row["input_sha256"] != imported["input_sha256"]
    ):
        return  # superseded job succeeds without publishing stale analytical output
    if row["published_generation"] == imported["generation"]:
        return
    revision = InventoryRevision(
        review_id=row["id"],
        revision=row["current_revision"] + 1,
        author_id=actor.actor_id,
        recommendation=recommendation,
    )
    envelope = InventoryReviewEnvelope(
        revision=revision,
        advisory=AdvisoryDraft.model_validate(advisory["draft"]),
        explanation_provider=advisory["provider"],
        explanation_model=advisory["model"],
        quality_sha256=hashlib.sha256(
            json.dumps(
                dict(quality), sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode()
        ).hexdigest(),
    )
    session.execute(
        text("""
        INSERT INTO inventory.revisions(tenant_id,case_id,revision,generation,
        author_id,body,sha256,quality,advisory) VALUES(:t,:case,:r,:g,:author,:body,:sha,
        CAST(:quality AS jsonb),CAST(:advisory AS jsonb))
        """),
        {
            "t": tenant_id,
            "case": row["id"],
            "r": revision.revision,
            "g": imported["generation"],
            "author": actor.actor_id,
            "body": envelope.model_dump_json(),
            "sha": digest(envelope),
            "quality": json.dumps(dict(quality)),
            "advisory": json.dumps(dict(advisory)),
        },
    )
    session.execute(
        text("""
        UPDATE inventory.cases SET current_revision=:r,published_generation=:g,
        fresh_until=clock_timestamp()+interval '24 hours',updated_at=clock_timestamp()
        WHERE tenant_id=:t AND id=:case
        """),
        {"r": revision.revision, "g": imported["generation"], "t": tenant_id, "case": row["id"]},
    )
    _event(
        session,
        actor,
        row["id"],
        "computed",
        revision.revision,
        digest(envelope),
        {"generation": imported["generation"], "pipeline_run_id": recommendation.pipeline_run_id},
    )


def _revision(
    session: Executor, actor: ActorContext, case_id: UUID, number: int
) -> tuple[InventoryRevision, Mapping[str, Any]]:
    stored = _one(
        session,
        "SELECT * FROM inventory.revisions WHERE tenant_id=:t AND case_id=:case AND revision=:r",
        {"t": actor.tenant_id, "case": case_id, "r": number},
    )
    envelope = InventoryReviewEnvelope.model_validate_json(stored["body"])
    revision = envelope.revision
    quality_sha = hashlib.sha256(
        json.dumps(
            stored["quality"], sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()
    if (
        digest(envelope) != stored["sha256"]
        or envelope.quality_sha256 != quality_sha
        or envelope.advisory.model_dump(mode="json") != stored["advisory"]["draft"]
        or envelope.explanation_provider != stored["advisory"]["provider"]
        or envelope.explanation_model != stored["advisory"]["model"]
        or revision.review_id != case_id
        or revision.recommendation.tenant_id != actor.tenant_id
    ):
        raise InventoryConflictError()
    return revision, stored


def _approval(
    session: Executor, actor: ActorContext, case_id: UUID, number: int
) -> Mapping[str, Any] | None:
    result = (
        session.execute(
            text(
                """
        SELECT * FROM inventory.approvals WHERE tenant_id=:t AND case_id=:case AND
        revision=:r
        """
            ),
            {"t": actor.tenant_id, "case": case_id, "r": number},
        )
        .mappings()
        .one_or_none()
    )

    return None if result is None else dict(result)


def _ready(session: Executor, row: Mapping[str, Any]) -> bool:
    now: datetime = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    return bool(
        row["current_revision"]
        and row["generation"] == row["published_generation"]
        and row["fresh_until"] is not None
        and row["fresh_until"] > now
    )


def list_cases(session: Session, actor: ActorContext) -> list[dict[str, Any]]:
    current_grant(session, actor)
    rows = session.execute(
        text("SELECT id FROM inventory.cases WHERE tenant_id=:t ORDER BY sku,site"),
        {"t": actor.tenant_id},
    ).scalars()
    return [case_view(session, actor, case_id, detail=False) for case_id in rows]


def case_view(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    *,
    detail: bool = True,
    revision_no: int | None = None,
) -> dict[str, Any]:
    grant = current_grant(session, actor)
    row = _case(session, actor, case_id)
    ready = _ready(session, row)
    result: dict[str, Any] = {
        "id": str(case_id),
        "sku": row["sku"],
        "site": row["site"],
        "product_name": row["product_name"],
        "category": row["category"],
        "site_name": row["site_name"],
        "generation": row["generation"],
        "current_revision": row["current_revision"],
        "fresh_until": row["fresh_until"].isoformat() if row["fresh_until"] else None,
        "authority_ready": ready,
        "status": "processing" if not ready else "needs_review",
    }
    if not row["current_revision"]:
        return result
    revision, stored = _revision(session, actor, case_id, revision_no or row["current_revision"])
    rec = revision.recommendation
    decision = _approval(session, actor, case_id, revision.revision)
    if revision.revision != row["current_revision"]:
        ready = False
        result["status"] = "superseded"
        result["authority_ready"] = False
    if ready and decision:
        result["status"] = decision["decision"]
    result.update(
        {
            "revision": revision.revision,
            "revision_sha256": stored["sha256"],
            "quantity": rec.quantity,
            "lead_days": rec.lead_days,
            "on_hand": rec.on_hand,
            "on_order": rec.on_order,
            "allocated": rec.allocated,
            "buffer": rec.buffer,
            "lead_demand": sum(p.units for p in rec.predictions),
            "model": rec.model_version,
            "as_of": rec.as_of.isoformat(),
            "author_id": str(revision.author_id),
            "approval": None
            if decision is None
            else {
                "actor_id": str(decision["actor_id"]),
                "decision": decision["decision"],
                "at": decision["created_at"].isoformat(),
            },
            "can_approve": ready
            and actor.role == Role.APPROVER
            and "approver" in grant.duties
            and actor.actor_id != revision.author_id,
            "can_export": ready and decision is not None and decision["decision"] == "approved",
        }
    )
    if detail:
        # Use the frozen import for this revision, not mutable latest source rows.
        source = _one(
            session,
            "SELECT input_payload::jsonb->'sales' AS sales FROM inventory.imports "
            "WHERE tenant_id=:t AND case_id=:case AND generation=:g",
            {"t": actor.tenant_id, "case": case_id, "g": stored["generation"]},
        )
        supplier = None
        component = None
        if "steward" in grant.duties and "supplier-record" in grant.restricted_sources:
            private = _one(
                session,
                "SELECT input_payload FROM inventory.imports "
                "WHERE tenant_id=:t AND case_id=:case AND generation=:g",
                {"t": actor.tenant_id, "case": case_id, "g": stored["generation"]},
            )
            private_input = InventoryInput.model_validate_json(private["input_payload"])
            supplier = private_input.supplier_name
            component = private_input.component_name
        result.update(
            {
                "actuals": source["sales"],
                "predictions": [p.model_dump(mode="json") for p in rec.predictions],
                "quality": stored["quality"],
                "advisory": stored["advisory"],
                "pipeline_run_id": rec.pipeline_run_id,
                "forecast_run_id": rec.forecast_run_id,
                "dataset_sha256": rec.dataset_version,
                "authority_version": rec.authority_version,
                "sources": [s.model_dump() for s in authorised_sources(actor, grant, rec)],
                "supplier": supplier,
                "graph": {
                    "supplier": supplier or "Restricted supplier",
                    "component": component or "Restricted component",
                    "sku": row["sku"],
                    "site": row["site_name"],
                },
                "revisions": [
                    dict(r)
                    for r in session.execute(
                        text(
                            """
        SELECT revision,sha256,created_at FROM inventory.revisions WHERE tenant_id=:t AND
        case_id=:case ORDER BY revision DESC
        """
                        ),
                        {"t": actor.tenant_id, "case": case_id},
                    ).mappings()
                ],
            }
        )
    return result


def decide(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    *,
    revision_no: int,
    sha256: str,
    decision: str,
    comment: str,
) -> dict[str, Any]:
    current_grant(session, actor)
    row = _case(session, actor, case_id, lock=True)
    grant = current_grant(session, actor, lock=True)
    if not _ready(session, row) or row["current_revision"] != revision_no:
        raise InventoryConflictError()
    revision, stored = _revision(session, actor, case_id, revision_no)
    if sha256 != stored["sha256"]:
        raise InventoryConflictError()
    approve_inventory(actor, grant, revision, digest(revision))
    previous = _approval(session, actor, case_id, revision_no)
    if previous:
        if (
            previous["actor_id"] != actor.actor_id
            or previous["decision"] != decision
            or previous["comment"] != comment
        ):
            raise InventoryConflictError()
    else:
        session.execute(
            text(
                """
        INSERT INTO
        inventory.approvals(tenant_id,case_id,revision,sha256,actor_id,decision,comment)
        VALUES(:t,:case,:r,:sha,:actor,:decision,:comment)
        """
            ),
            {
                "t": actor.tenant_id,
                "case": case_id,
                "r": revision_no,
                "sha": sha256,
                "actor": actor.actor_id,
                "decision": decision,
                "comment": comment,
            },
        )
        _event(session, actor, case_id, decision, revision_no, sha256)
    return case_view(session, actor, case_id)


def export_release(
    session: Session, actor: ActorContext, case_id: UUID, *, revision_no: int, sha256: str
) -> bytes:
    current_grant(session, actor)
    row = _case(session, actor, case_id, lock=True)
    current_grant(session, actor, lock=True)
    if not _ready(session, row) or row["current_revision"] != revision_no:
        raise InventoryConflictError()
    revision, stored = _revision(session, actor, case_id, revision_no)
    if stored["sha256"] != sha256:
        raise InventoryConflictError()
    decision = _approval(session, actor, case_id, revision_no)
    if not decision or decision["decision"] != "approved":
        raise InventoryConflictError()
    user = _one(
        session,
        "SELECT role FROM public.users WHERE tenant_id=:t AND id=:id FOR SHARE",
        {"t": actor.tenant_id, "id": decision["actor_id"]},
    )
    approver = ActorContext(
        tenant_id=actor.tenant_id, actor_id=decision["actor_id"], role=Role(user["role"])
    )
    approver_grant = current_grant(session, approver, lock=True)
    approval: InventoryApproval = approve_inventory(
        approver, approver_grant, revision, digest(revision)
    )
    rec = revision.recommendation
    body = json.dumps(
        {
            "schema": "evidenceguard.inventory-release.v1",
            "case_id": str(case_id),
            "revision": revision_no,
            "revision_sha256": sha256,
            "sku": rec.sku,
            "site": rec.site,
            "quantity": rec.quantity,
            "authority_generation": row["generation"],
            "dataset_sha256": rec.dataset_version,
            "pipeline_run_id": rec.pipeline_run_id,
            "approver_id": str(approval.approver_id),
            "advisory_only": True,
        },
        sort_keys=True,
    ).encode()
    _event(
        session,
        actor,
        case_id,
        "exported",
        revision_no,
        sha256,
        {"export_sha256": hashlib.sha256(body).hexdigest()},
    )
    return body


def evidence(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    source_id: str,
    *,
    revision_no: int,
    sha256: str,
    additional_sources: tuple[str, ...] = (),
) -> dict[str, Any]:
    grant = current_grant(session, actor)
    if additional_sources:
        if set(additional_sources) - {"supplier-record"}:
            raise InventoryDeniedError()
        grant = grant.model_copy(
            update={
                "duties": tuple(sorted(set(grant.duties) | {"steward"})),
                "restricted_sources": tuple(
                    sorted(set(grant.restricted_sources) | set(additional_sources))
                ),
            }
        )
    _case(session, actor, case_id)
    revision, stored = _revision(session, actor, case_id, revision_no)
    if stored["sha256"] != sha256:
        raise InventoryConflictError()
    if source_id not in {
        "curated-recommendation",
        "sales-batch",
        "daily-demand",
        "model-evaluation",
    } and ("steward" not in grant.duties or source_id not in grant.restricted_sources):
        raise InventoryDeniedError()
    require_source(actor, grant, revision.recommendation, source_id)  # before source payload read
    source = _one(
        session,
        """
        SELECT input_payload FROM inventory.imports WHERE tenant_id=:t AND case_id=:case
        AND generation=:g
        """,
        {"t": actor.tenant_id, "case": case_id, "g": stored["generation"]},
    )
    inputs = InventoryInput.model_validate_json(source["input_payload"])
    if source_id == "supplier-record":
        return {
            "source_id": source_id,
            "classification": "restricted",
            "version": inputs.source_version,
            "supplier": inputs.supplier_name,
            "component": inputs.component_name,
            "lead_days": inputs.lead_days,
            "note": (
                "Synthetic supplier notice: confirmed replenishment lead time is "
                f"{inputs.lead_days} calendar days."
            ),
        }
    if source_id in {"sales-batch", "daily-demand"}:
        return {
            "source_id": source_id,
            "classification": "internal",
            "rows": len(inputs.sales),
            "daily_sales": [p.model_dump(mode="json") for p in inputs.sales],
            "quality": stored["quality"],
        }
    if source_id == "model-evaluation":
        return {"source_id": source_id, "quality": stored["quality"]}
    if source_id == "curated-recommendation":
        return {
            "source_id": source_id,
            "classification": "internal",
            "quantity": revision.recommendation.quantity,
            "rule": "max(0, lead-time demand + buffer - (on hand + on order - allocated))",
            "revision_sha256": stored["sha256"],
        }
    raise InventoryDeniedError()


def audit_rows(session: Session, actor: ActorContext) -> list[dict[str, Any]]:
    current_grant(session, actor)
    rows = session.execute(
        text("""
        SELECT a.sequence,a.case_id,c.sku,a.actor_id,a.event,a.revision,
        a.sha256,a.details,a.created_at FROM inventory.audit a JOIN inventory.cases c ON
        c.tenant_id=a.tenant_id AND c.id=a.case_id WHERE a.tenant_id=:t ORDER BY
        a.sequence DESC LIMIT 200
        """),
        {"t": actor.tenant_id},
    ).mappings()
    return [dict(r) for r in rows]


def pipeline_rows(session: Session, actor: ActorContext) -> list[dict[str, Any]]:
    current_grant(session, actor)
    rows = session.execute(
        text("""
        SELECT i.id,i.case_id,c.sku,i.generation,i.job_id,j.status,
        j.attempt,j.last_error,i.created_at,r.quality,r.sha256 FROM inventory.imports i
        JOIN inventory.cases c ON c.tenant_id=i.tenant_id AND c.id=i.case_id JOIN
        public.jobs j ON j.tenant_id=i.tenant_id AND j.id=i.job_id LEFT JOIN
        inventory.revisions r ON r.tenant_id=i.tenant_id AND r.case_id=i.case_id AND
        r.generation=i.generation WHERE i.tenant_id=:t ORDER BY i.created_at DESC LIMIT
        100
        """),
        {"t": actor.tenant_id},
    ).mappings()
    return [dict(r) for r in rows]


def create_demo_session(session: Session, persona: str) -> tuple[str, ActorContext]:
    if persona not in PERSONAS:
        raise InventoryDeniedError()
    actor_id, _name, role = PERSONAS[persona]
    actor = ActorContext(tenant_id=demo_tenant_id(DEMO_SLUG), actor_id=actor_id, role=role)
    current_grant(session, actor)
    token = secrets.token_urlsafe(32)
    session.execute(
        text(
            """
        INSERT INTO inventory.sessions(secret_sha256,tenant_id,actor_id,expires_at)
        VALUES(:sha,:t,:actor,clock_timestamp()+interval '8 hours')
        """
        ),
        {
            "sha": hashlib.sha256(token.encode()).hexdigest(),
            "t": actor.tenant_id,
            "actor": actor.actor_id,
        },
    )
    return token, actor


def session_actor(session: Session, token: str, mode: str = "synthetic") -> ActorContext | None:
    if len(token) > 128:
        return None
    row = (
        session.execute(
            text("""
        SELECT s.tenant_id,s.actor_id,u.role FROM inventory.sessions s JOIN public.users u
        ON u.tenant_id=s.tenant_id AND u.id=s.actor_id WHERE secret_sha256=:sha AND
        expires_at>clock_timestamp() AND auth_mode=:mode
        """),
            {"sha": hashlib.sha256(token.encode()).hexdigest(), "mode": mode},
        )
        .mappings()
        .one_or_none()
    )
    if not row:
        return None
    actor = ActorContext(
        tenant_id=row["tenant_id"], actor_id=row["actor_id"], role=Role(row["role"])
    )
    current_grant(session, actor)
    return actor


def supplier_scope(session: Session, actor: ActorContext, case_id: UUID) -> list[dict[str, Any]]:
    current_grant(session, actor)
    _case(session, actor, case_id)
    rows = session.execute(
        text("""
        SELECT c.id,c.sku,c.site,c.product_name,c.site_name FROM inventory.cases c WHERE
        c.tenant_id=:t AND c.input_payload::jsonb->>'supplier_id'=(SELECT
        input_payload::jsonb->>'supplier_id' FROM inventory.cases WHERE tenant_id=:t AND
        id=:id) ORDER BY c.id
        """),
        {"t": actor.tenant_id, "id": case_id},
    ).mappings()
    return [dict(r) for r in rows]


def change_lead_time(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    *,
    lead_days: int,
    expected_generation: int,
    request_id: UUID,
) -> dict[str, Any]:
    if type(lead_days) is not int or not 1 <= lead_days <= 90:
        raise InventoryConflictError()
    grant = current_grant(session, actor)
    if not ({"planner", "steward"} & set(grant.duties)):
        raise InventoryDeniedError()
    _case(session, actor, case_id)
    supplier = _one(
        session,
        """
        SELECT input_payload::jsonb->>'supplier_id' AS supplier FROM inventory.cases WHERE
        tenant_id=:t AND id=:id
        """,
        {"t": actor.tenant_id, "id": case_id},
    )["supplier"]
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:scope))"),
        {"scope": f"inventory:{actor.tenant_id}:{supplier}"},
    )
    scope = supplier_scope(session, actor, case_id)
    for candidate in scope:
        _case(session, actor, candidate["id"], lock=True)
    replay = (
        session.execute(
            text("SELECT * FROM inventory.imports WHERE tenant_id=:t AND request_id=:id"),
            {"t": actor.tenant_id, "id": request_id},
        )
        .mappings()
        .one_or_none()
    )
    if replay is not None:
        prior = InventoryInput.model_validate_json(replay["input_payload"])
        if (
            replay["case_id"] != case_id
            or prior.lead_days != lead_days
            or replay["generation"] != expected_generation + 1
            or replay["handoff_payload"] is not None
        ):
            raise InventoryConflictError()
        return {
            "case_id": str(case_id),
            "job_id": str(replay["job_id"]),
            "generation": replay["generation"],
            "affected_case_ids": [str(c["id"]) for c in scope],
        }
    row = _case(session, actor, case_id)
    if row["generation"] != expected_generation:
        raise InventoryConflictError()
    source = _one(
        session,
        "SELECT input_payload FROM inventory.cases WHERE tenant_id=:t AND id=:id",
        {"t": actor.tenant_id, "id": case_id},
    )
    original = InventoryInput.model_validate_json(source["input_payload"])
    delta = lead_days - original.lead_days
    updates = []
    for candidate in scope:
        source = _one(
            session,
            "SELECT generation,input_payload FROM inventory.cases WHERE tenant_id=:t AND id=:id",
            {"t": actor.tenant_id, "id": candidate["id"]},
        )
        inputs = InventoryInput.model_validate_json(source["input_payload"])
        if not 1 <= inputs.lead_days + delta <= 90:
            raise InventoryConflictError()
        updated = inputs.model_copy(
            update={
                "lead_days": inputs.lead_days + delta,
                "source_version": inputs.source_version + 1,
            }
        )
        updates.append((candidate, source["generation"], updated))
    receipt = None
    for candidate, generation, updated in updates:
        result = register_source(
            session,
            actor,
            candidate["id"],
            inputs=updated,
            expected_generation=generation,
            request_id=request_id
            if candidate["id"] == case_id
            else uuid5(request_id, str(candidate["id"])),
            allow_planner=True,
        )
        if candidate["id"] == case_id:
            receipt = result
    if receipt is None:
        raise InventoryConflictError()
    receipt["affected_case_ids"] = [str(c["id"]) for c in scope]
    return receipt


def reserve_source(
    session: Session,
    actor: ActorContext,
    case_id: UUID,
    *,
    inputs: InventoryInput,
    expected_generation: int,
    request_id: UUID,
) -> dict[str, Any]:
    grant = current_grant(session, actor)
    if "steward" not in grant.duties:
        raise InventoryDeniedError()
    row = _case(session, actor, case_id, lock=True)
    current_grant(session, actor, lock=True)
    existing = (
        session.execute(
            text(
                "SELECT case_id,generation,input_sha256 FROM inventory.source_reservations "
                "WHERE tenant_id=:t AND request_id=:id"
            ),
            {"t": actor.tenant_id, "id": request_id},
        )
        .mappings()
        .one_or_none()
    )
    if existing:
        if (
            existing["case_id"] != case_id
            or existing["generation"] != expected_generation + 1
            or existing["input_sha256"] != digest(inputs)
        ):
            raise InventoryConflictError()
        return {"case_id": str(case_id), "generation": existing["generation"]}
    if (
        row["generation"] != expected_generation
        or inputs.source_version <= row["source_version"]
        or inputs.sku != row["sku"]
        or inputs.site != row["site"]
    ):
        raise InventoryConflictError()
    generation = expected_generation + 1
    session.execute(
        text("""INSERT INTO inventory.source_reservations(tenant_id,case_id,generation,
        author_id,request_id,input_sha256) VALUES(:t,:case,:g,:actor,:request,:sha)"""),
        {
            "t": actor.tenant_id,
            "case": case_id,
            "g": generation,
            "actor": actor.actor_id,
            "request": request_id,
            "sha": digest(inputs),
        },
    )
    session.execute(
        text("""UPDATE inventory.cases SET generation=:g,input_payload=:body,
        input_sha256=:sha,fresh_until=NULL,updated_at=clock_timestamp()
        WHERE tenant_id=:t AND id=:case"""),
        {
            "t": actor.tenant_id,
            "case": case_id,
            "g": generation,
            "body": inputs.model_dump_json(),
            "sha": digest(inputs),
        },
    )
    _event(
        session,
        actor,
        case_id,
        "source_registered",
        details={"generation": generation, "producer": "fabric"},
    )
    return {"case_id": str(case_id), "generation": generation}
