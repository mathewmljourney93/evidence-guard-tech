"""Enterprise mode routes on the existing inventory app and identity dependency."""

import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from evidenceguard_api.database import AppDatabase
from evidenceguard_domain.context import ActorContext
from evidenceguard_domain.enterprise import (
    AccessRequest,
    ControlEvidence,
    ExceptionRequest,
    ReleaseConfig,
    canonical,
)
from evidenceguard_domain.inventory import InventoryDeniedError
from evidenceguard_observability.audit_signing import sign_pack
from evidenceguard_persistence import enterprise as store
from evidenceguard_persistence.db import transaction


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ControlBody(Body):
    revision: int = Field(strict=True, ge=1)
    evidence: ControlEvidence | None = None
    artifact_text: str | None = Field(default=None, min_length=1, max_length=20000)
    remediation: Literal["none", "open", "in_progress", "resolved"] = "open"
    policy_version: int = Field(strict=True, ge=1)


class DecisionBody(Body):
    decision: Literal["approved", "rejected"]


class HoldBody(Body):
    release_id: UUID | None = None


class GroupBody(Body):
    subject_id: UUID
    expires_at: datetime
    revoked: bool = False


class ReviewBody(Body):
    subject_id: UUID
    snapshot_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    decision: Literal["retain", "revoke"]


class IncidentBody(Body):
    code: Literal["dead_jobs", "queue_delay", "backup_restore", "access_incident"]
    severity: Literal["low", "medium", "high"] = "medium"


class IncidentAction(Body):
    revision: int = Field(strict=True, ge=1)
    action: Literal["recover", "close"]
    recovery_id: UUID | None = None


class ReleaseDecision(Body):
    config_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    report_sha256: str = Field(pattern="^[a-f0-9]{64}$")


def install(app: FastAPI, db: AppDatabase, actor: Callable[..., ActorContext]) -> None:
    prefix = "/v1/inventory/enterprise"

    @app.get(prefix + "/readyz")
    def ready() -> Response:
        try:
            with transaction(db.session_factory()) as session:
                version = session.execute(
                    text("SELECT max(version) FROM enterprise.schema_version")
                ).scalar_one()
            return Response(
                content='{"ready":true}' if version == 1 else '{"ready":false}',
                status_code=200 if version == 1 else 503,
                media_type="application/json",
            )
        except SQLAlchemyError:
            return Response(status_code=503)

    @app.get(prefix + "/controls")
    def controls(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {
                "items": store.controls(session, current),
                "exceptions": store.exceptions(session, current),
            }

    @app.post(prefix + "/controls/{control_id}")
    def revise(
        control_id: UUID, body: ControlBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.revise_control(
                session,
                current,
                control_id,
                body.revision,
                body.evidence,
                body.remediation,
                body.policy_version,
                body.artifact_text,
            )

    @app.get(prefix + "/controls/{control_id}/evidence")
    def control_evidence(
        control_id: UUID,
        current: Annotated[ActorContext, Depends(actor)],
        revision: Annotated[int, Query(ge=1)],
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.control_artifact(session, current, control_id, revision)

    @app.post(prefix + "/exceptions", status_code=201)
    def request_exception(
        body: ExceptionRequest, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"id": store.request_exception(session, current, body)}

    @app.post(prefix + "/exceptions/{identity}/decision")
    def exception_decision(
        identity: UUID, body: DecisionBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.decide_exception(session, current, identity, body.decision)
        return {"recorded": True}

    @app.get(prefix + "/privacy")
    def privacy(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.privacy(session, current)

    @app.get(prefix + "/privacy/search")
    def search(
        current: Annotated[ActorContext, Depends(actor)],
        q: Annotated[str, Query(min_length=1, max_length=120)],
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"items": store.search_personal(session, current, q)}

    @app.post(prefix + "/privacy/{subject}/holds")
    def hold(
        subject: UUID, body: HoldBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"id": store.hold_subject(session, current, subject, body.release_id)}

    @app.post(prefix + "/privacy/{subject}/erasure", status_code=201)
    def erasure(subject: UUID, current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"id": store.request_erasure(session, current, subject)}

    @app.post(prefix + "/erasure/{identity}/complete")
    def complete(
        identity: UUID, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        from evidenceguard_observability.privacy_ledger import update

        with transaction(db.session_factory()) as session:

            def prepare(tenant: UUID, subject: UUID, request: UUID) -> None:
                journal = store.prepare_erasure(session, current, subject, request)
                update(tenant, subject, request, journal, "prepared")

            result = store.erase(session, current, identity, prepare)
        # Confirm committed database state in a new coordinated transaction before promoting
        # the external intent. A crash or failed commit leaves a restore-blocking prepared intent.
        with transaction(db.session_factory()) as session:
            journal = store.prepare_erasure(session, current, result["subject_id"], identity)
            update(current.tenant_id, result["subject_id"], identity, journal, "committed")
        return result

    @app.post(prefix + "/privacy/retention-sweep")
    def retention(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"requests": store.retention_sweep(session, current)}

    @app.get(prefix + "/access")
    def access(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.access_state(session, current)

    @app.post(prefix + "/access/requests", status_code=201)
    def request_access(
        body: AccessRequest, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"id": store.request_access(session, current, body)}

    @app.post(prefix + "/access/{identity}/decision")
    def access_decision(
        identity: UUID, body: DecisionBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.decide_access(session, current, identity, body.decision)
        return {"recorded": True}

    @app.post(prefix + "/groups/{group}/membership")
    def group_member(
        group: UUID, body: GroupBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.group_member(
                session, current, group, body.subject_id, body.expires_at, body.revoked
            )
        return {"recorded": True}

    @app.get(prefix + "/access/{subject}/snapshot")
    def snapshot(subject: UUID, current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.access_snapshot(session, current, subject)

    @app.post(prefix + "/access/reviews")
    def access_review(
        body: ReviewBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.review_access(
                session, current, body.subject_id, body.snapshot_sha256, body.decision
            )
        return {"recorded": True}

    @app.post(prefix + "/principals/{subject}/revoke")
    def revoke(subject: UUID, current: Annotated[ActorContext, Depends(actor)]) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.revoke_principal(session, current, subject)
        return {"revoked": True}

    @app.post(prefix + "/principals/{subject}/restore")
    def restore(subject: UUID, current: Annotated[ActorContext, Depends(actor)]) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.restore_principal(session, current, subject)
        return {"restored_baseline": True}

    @app.get(prefix + "/operations")
    def operations(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.operations(session, current)

    @app.post(prefix + "/incidents", status_code=201)
    def incident(
        body: IncidentBody, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"id": store.create_incident(session, current, body.code, body.severity)}

    @app.post(prefix + "/incidents/{identity}/action")
    def incident_action(
        identity: UUID, body: IncidentAction, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.incident_action(
                session, current, identity, body.revision, body.action, body.recovery_id
            )
        return {"recorded": True}

    @app.get(prefix + "/releases")
    def releases(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.releases(session, current)

    @app.post(prefix + "/releases", status_code=202)
    def release(
        body: ReleaseConfig, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.create_release(session, current, body)

    @app.post(prefix + "/releases/{identity}/approve")
    def release_approve(
        identity: UUID, body: ReleaseDecision, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, bool]:
        with transaction(db.session_factory()) as session:
            store.approve_release(
                session, current, identity, body.config_sha256, body.report_sha256
            )
        return {"activated": True}

    @app.get(prefix + "/audit")
    def audit(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            store.require_actor(session, current, "steward")
            return {
                "items": store._rows(
                    session,
                    (
                        """
                        SELECT event,resource_id,revision,sha256,created_at FROM
                        enterprise.audit WHERE tenant_id=:t ORDER BY sequence DESC LIMIT 200
                        """
                    ),
                    t=current.tenant_id,
                )
            }

    @app.post(prefix + "/audit-pack")
    def pack(current: Annotated[ActorContext, Depends(actor)]) -> Response:
        with transaction(db.session_factory()) as session:
            snapshot = store.pack_snapshot(session, current)
        key = os.environ.get("EG_ENTERPRISE_SIGNING_KEY")
        if not key:
            raise InventoryDeniedError()
        signed = sign_pack(snapshot, Path(key).read_bytes())
        return Response(
            canonical(signed),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="evidenceguard-audit-pack.json"'},
        )
