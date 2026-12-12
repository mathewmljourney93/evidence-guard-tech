"""Tenant-scoped enterprise controls; all protected mutations share one coordinator lock."""

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any
from uuid import UUID, uuid4, uuid5

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.enterprise import (
    SUITE_VERSION,
    AccessRequest,
    AssuranceReport,
    ControlEvidence,
    ExceptionRequest,
    ReleaseConfig,
    assurance_fixture_digest,
    bounded_expiry,
    sha,
)
from evidenceguard_domain.inventory import InventoryConflictError, InventoryDeniedError
from evidenceguard_domain.jobs import JobPayload
from evidenceguard_persistence import inventory
from evidenceguard_persistence.accounts import demo_tenant_id
from evidenceguard_persistence.db import transaction
from evidenceguard_persistence.jobs import FencedSession, enqueue

EVAL_KIND = "enterprise_assurance"
NAMESPACE = UUID("9473a269-c721-42fe-9ed3-a7bb0fd21c04")
Executor = Session | FencedSession


def _row(session: Executor, sql: str, **params: Any) -> dict[str, Any]:
    row = session.execute(text(sql), params).mappings().one_or_none()
    if row is None:
        raise InventoryDeniedError()
    return dict(row)


def _rows(session: Executor, sql: str, **params: Any) -> list[dict[str, Any]]:
    return [dict(row) for row in session.execute(text(sql), params).mappings()]


def now(session: Executor) -> datetime:
    return session.execute(text("SELECT clock_timestamp()")).scalar_one()  # type: ignore[no-any-return]


def require_actor(session: Executor, actor: ActorContext, duty: str | None = None) -> None:
    grant = inventory.current_grant(session, actor)
    principal = _row(
        session,
        "SELECT enabled FROM enterprise.principals WHERE tenant_id=:t AND actor_id=:a",
        t=actor.tenant_id,
        a=actor.actor_id,
    )
    if not principal["enabled"] or (duty is not None and duty not in grant.duties):
        raise InventoryDeniedError()


def lock(session: Executor, actor: ActorContext, duty: str | None = None) -> None:
    _row(
        session,
        "SELECT revision FROM enterprise.state WHERE tenant_id=:t FOR UPDATE",
        t=actor.tenant_id,
    )
    require_actor(session, actor, duty)
    inventory.current_grant(session, actor, lock=True)


def audit(session: Executor, actor: ActorContext, event: str, resource: UUID) -> None:
    # No document content, comments, subject names or identifying content hashes are logged.
    state = _row(
        session,
        """
        UPDATE enterprise.state SET revision=revision+1 WHERE tenant_id=:t RETURNING revision
        """,
        t=actor.tenant_id,
    )
    previous = (
        session.execute(
            text(
                """
                SELECT sha256 FROM enterprise.audit WHERE tenant_id=:t ORDER BY sequence DESC
                LIMIT 1
                """
            ),
            {"t": actor.tenant_id},
        ).scalar_one_or_none()
        or "0" * 64
    )
    at = now(session).astimezone(UTC)
    body = {
        "tenant_id": str(actor.tenant_id),
        "actor_id": str(actor.actor_id),
        "event": event,
        "resource_id": str(resource),
        "revision": state["revision"],
        "previous_sha256": previous,
        "created_at": at.isoformat(),
    }
    session.execute(
        text("""
             INSERT INTO enterprise.audit (tenant_id,actor_id,event,resource_id, revision,
             previous_sha256,sha256,created_at) VALUES(:t,:a,:e,:id,:r,:prev,:sha,:at)
             """),
        {
            "t": actor.tenant_id,
            "a": actor.actor_id,
            "e": event,
            "id": resource,
            "r": state["revision"],
            "prev": previous,
            "sha": sha(body),
            "at": at,
        },
    )


def migrate(factory: sessionmaker[Session]) -> None:
    with transaction(factory) as session:
        session.execute(text("SELECT pg_advisory_xact_lock(hashtext('enterprise.migrate'))"))
        if (
            session.execute(text("SELECT to_regclass('enterprise.schema_version')")).scalar_one()
            is None
        ):
            session.execute(
                text(
                    files("evidenceguard_persistence")
                    .joinpath("enterprise_migrations/0001.sql")
                    .read_text()
                )
            )


def seed(factory: sessionmaker[Session]) -> None:
    tenant = demo_tenant_id(inventory.DEMO_SLUG)
    steward = inventory.PERSONAS["steward"][0]
    with transaction(factory) as session:
        session.execute(
            text(
                """
                INSERT INTO enterprise.state(tenant_id,journal_id) VALUES(:t, :journal) ON
                CONFLICT DO NOTHING
                """
            ),
            {"t": tenant, "journal": uuid5(NAMESPACE, "journal:" + str(tenant))},
        )
        for principal_id, _name, _role in inventory.PERSONAS.values():
            session.execute(
                text(
                    """
                    INSERT INTO enterprise.principals(tenant_id,actor_id) VALUES(:t,:a) ON
                    CONFLICT DO NOTHING
                    """
                ),
                {"t": tenant, "a": principal_id},
            )
        cases = _rows(
            session, "SELECT id,sku FROM inventory.cases WHERE tenant_id=:t ORDER BY sku", t=tenant
        )
        actor = ActorContext(tenant_id=tenant, actor_id=steward, role=Role.REVIEWER)
        lock(session, actor, "steward")
        for case in cases[:4]:
            control = uuid5(NAMESPACE, str(case["id"]))
            existing = session.execute(
                text("SELECT 1 FROM enterprise.controls WHERE tenant_id=:t AND id=:id"),
                {"t": tenant, "id": control},
            ).first()
            if existing:
                continue
            artifact = (
                f"Entirely synthetic supplier assurance evidence for {case['sku']}. Control SUP-01."
            )
            artifact_sha = hashlib.sha256(artifact.encode()).hexdigest()
            session.execute(
                text(
                    """
                    INSERT INTO enterprise.control_artifacts(tenant_id,sha256,
                    source_id,content,created_by) VALUES(:t, :sha,
                    'supplier-security-evidence',:c,:a) ON CONFLICT DO NOTHING
                    """
                ),
                {"t": tenant, "sha": artifact_sha, "c": artifact, "a": steward},
            )
            evidence = ControlEvidence(
                source_id="supplier-security-evidence",
                sha256=artifact_sha,
                valid_until=now(session) + timedelta(days=30),
            )
            session.execute(
                text(
                    """
                    INSERT INTO enterprise.controls (tenant_id,id,case_id,owner_id,
                    code,title,evidence, valid_until) VALUES(:t,:id,:case,:owner, 'SUP-01',
                    'Current supplier assurance evidence', CAST(:e AS jsonb), :until)
                    """
                ),
                {
                    "t": tenant,
                    "id": control,
                    "case": case["id"],
                    "owner": steward,
                    "e": evidence.model_dump_json(),
                    "until": evidence.valid_until,
                },
            )
            _control_history(session, actor, control)
        group = uuid5(NAMESPACE, "supplier-reviewers")
        session.execute(
            text(
                """
                INSERT INTO enterprise.groups(tenant_id,id,name,source_id, case_id)
                VALUES(:t,:id, 'SKU-A supplier evidence reviewers', 'supplier-record',:case) ON
                CONFLICT DO NOTHING
                """
            ),
            {"t": tenant, "id": group, "case": cases[0]["id"]},
        )
        for i in range(3):
            subject = uuid5(NAMESPACE, f"contact-{i}")
            if session.execute(
                text("SELECT 1 FROM enterprise.subjects WHERE tenant_id=:t AND id=:id"),
                {"t": tenant, "id": subject},
            ).first():
                continue
            session.execute(
                text(
                    "INSERT INTO "
                    "enterprise.subjects(tenant_id,id,retention_until) "
                    "VALUES(:t,:id,:until)"
                ),
                {
                    "t": tenant,
                    "id": subject,
                    "until": now(session) + timedelta(days=-1 if i == 0 else 30),
                },
            )
            for kind, content in (
                (
                    "document",
                    f"Synthetic supplier contact {i}: person{i}@example.invalid. "
                    "Supplier review only.",
                ),
                ("search_fragment", f"person{i}@example.invalid synthetic supplier contact"),
                (
                    "derived_record",
                    f"Review contact person{i}@example.invalid; no real individual.",
                ),
            ):
                # Actual vector-bearing rows are deleted with the other content in erasure.
                vector = (
                    "[" + ",".join(["1"] + ["0"] * 1023) + "]"
                    if kind == "search_fragment"
                    else None
                )
                session.execute(
                    text("""
                         INSERT INTO enterprise.personal_objects (tenant_id,id,
                         subject_id,kind,content, embedding) VALUES(:t,:id,:s,:k, :c,CAST(:v AS
                         vector))
                         """),
                    {
                        "t": tenant,
                        "id": uuid4(),
                        "s": subject,
                        "k": kind,
                        "c": content,
                        "v": vector,
                    },
                )
        audit(session, actor, "workspace_seeded", tenant)


def _control_history(session: Executor, actor: ActorContext, control_id: UUID) -> None:
    control = _row(
        session,
        "SELECT * FROM enterprise.controls WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=control_id,
    )
    body = {
        k: v.astimezone(UTC).isoformat()
        if isinstance(v, datetime)
        else str(v)
        if isinstance(v, UUID)
        else v
        for k, v in control.items()
    }
    session.execute(
        text("""
             INSERT INTO enterprise.control_history(tenant_id,id,revision, body,sha256)
             VALUES(:t,:id,:r,CAST(:body AS jsonb),:sha)
             """),
        {
            "t": actor.tenant_id,
            "id": control_id,
            "r": control["revision"],
            "body": json.dumps(body),
            "sha": sha(body),
        },
    )
    audit(session, actor, "control_revised", control_id)


def controls(session: Executor, actor: ActorContext) -> list[dict[str, Any]]:
    require_actor(session, actor)
    return _rows(
        session,
        """
        SELECT c.id,c.case_id,c.code,c.title,c.owner_id,c.revision, c.policy_version,
        c.required,c.valid_until,c.remediation,i.sku, i.product_name, CASE WHEN
        c.valid_until>clock_timestamp() THEN 'current' ELSE 'expired' END AS status FROM
        enterprise.controls c JOIN inventory.cases i ON i.tenant_id=c.tenant_id AND
        i.id=c.case_id WHERE c.tenant_id=:t ORDER BY i.sku
        """,
        t=actor.tenant_id,
    )


def revise_control(
    session: Executor,
    actor: ActorContext,
    control_id: UUID,
    revision: int,
    evidence: ControlEvidence | None,
    remediation: str,
    policy_version: int,
    artifact_text: str | None = None,
) -> dict[str, Any]:
    lock(session, actor, "steward")
    current = _row(
        session,
        "SELECT * FROM enterprise.controls WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=control_id,
    )
    if current["revision"] != revision or policy_version < current["policy_version"]:
        raise InventoryConflictError()
    if remediation not in {"none", "open", "in_progress", "resolved"}:
        raise InventoryConflictError()
    if evidence is not None:
        if evidence.valid_until > now(session) + timedelta(days=365):
            raise InventoryConflictError()
        if artifact_text is not None:
            if (
                not 1 <= len(artifact_text.encode()) <= 20000
                or hashlib.sha256(artifact_text.encode()).hexdigest() != evidence.sha256
            ):
                raise InventoryConflictError()
            session.execute(
                text(
                    """
                    INSERT INTO enterprise.control_artifacts(tenant_id,sha256,
                    source_id,content,created_by) VALUES(:t, :sha,:source,:c,:a) ON CONFLICT DO
                    NOTHING
                    """
                ),
                {
                    "t": actor.tenant_id,
                    "sha": evidence.sha256,
                    "source": evidence.source_id,
                    "c": artifact_text,
                    "a": actor.actor_id,
                },
            )
        _row(
            session,
            (
                """
                SELECT sha256 FROM enterprise.control_artifacts WHERE tenant_id=:t AND
                sha256=:sha AND source_id=:source
                """
            ),
            t=actor.tenant_id,
            sha=evidence.sha256,
            source=evidence.source_id,
        )
    elif artifact_text is not None:
        raise InventoryConflictError()
    session.execute(
        text("""
             UPDATE enterprise.controls SET revision=revision+1, policy_version=:p,
             evidence=CAST(:e AS jsonb),valid_until=:u, remediation=:rem WHERE tenant_id=:t AND
             id=:id
             """),
        {
            "t": actor.tenant_id,
            "id": control_id,
            "p": policy_version,
            "e": None if evidence is None else evidence.model_dump_json(),
            "u": None if evidence is None else evidence.valid_until,
            "rem": remediation,
        },
    )
    _control_history(session, actor, control_id)
    return next(c for c in controls(session, actor) if c["id"] == control_id)


def request_exception(session: Executor, actor: ActorContext, body: ExceptionRequest) -> UUID:
    lock(session, actor, "steward")
    control = _row(
        session,
        (
            """
            SELECT c.revision,i.generation FROM enterprise.controls c JOIN inventory.cases i ON
            i.tenant_id=c.tenant_id AND i.id=c.case_id WHERE c.tenant_id=:t AND c.id=:id
            """
        ),
        t=actor.tenant_id,
        id=body.control_id,
    )
    if (control["revision"], control["generation"]) != (
        body.control_revision,
        body.case_generation,
    ):
        raise InventoryConflictError()
    try:
        bounded_expiry(now(session), body.expires_at, max_seconds=86400 * 7)
    except ValueError:
        raise InventoryConflictError() from None
    existing = _rows(
        session,
        "SELECT * FROM enterprise.exceptions WHERE tenant_id=:t AND request_id=:r",
        t=actor.tenant_id,
        r=body.request_id,
    )
    if existing:
        old = existing[0]
        if (
            old["control_id"],
            old["control_revision"],
            old["case_generation"],
            old["expires_at"],
            old["reason"],
            old["requestor_id"],
        ) != (
            body.control_id,
            body.control_revision,
            body.case_generation,
            body.expires_at,
            body.reason,
            actor.actor_id,
        ):
            raise InventoryConflictError()
        return old["id"]  # type: ignore[no-any-return]
    identity = uuid4()
    session.execute(
        text(
            """
            INSERT INTO enterprise.exceptions (tenant_id,id,request_id,control_id,
            control_revision, case_generation,requestor_id,expires_at,reason)
            VALUES(:t,:id,:r,:c,:v,:g,:a,:e,:reason)
            """
        ),
        {
            "t": actor.tenant_id,
            "id": identity,
            "r": body.request_id,
            "c": body.control_id,
            "v": body.control_revision,
            "g": body.case_generation,
            "a": actor.actor_id,
            "e": body.expires_at,
            "reason": body.reason,
        },
    )
    audit(session, actor, "exception_requested", identity)
    return identity


def exceptions(session: Executor, actor: ActorContext) -> list[dict[str, Any]]:
    require_actor(session, actor)
    return _rows(
        session,
        """
        SELECT e.*,d.decision,d.approver_id FROM enterprise.exceptions e LEFT JOIN
        enterprise.exception_decisions d ON d.tenant_id=e.tenant_id AND d.exception_id=e.id
        WHERE e.tenant_id=:t ORDER BY e.created_at DESC
        """,
        t=actor.tenant_id,
    )


def decide_exception(session: Executor, actor: ActorContext, identity: UUID, decision: str) -> None:
    lock(session, actor, "approver")
    item = _row(
        session,
        """
        SELECT e.*,c.revision,i.generation FROM enterprise.exceptions e JOIN enterprise.controls
        c ON c.tenant_id=e.tenant_id AND c.id=e.control_id JOIN inventory.cases i ON
        i.tenant_id=c.tenant_id AND i.id=c.case_id WHERE e.tenant_id=:t AND e.id=:id
        """,
        t=actor.tenant_id,
        id=identity,
    )
    if item["requestor_id"] == actor.actor_id:
        raise InventoryDeniedError()
    if item["expires_at"] <= now(session) or (
        item["control_revision"],
        item["case_generation"],
    ) != (item["revision"], item["generation"]):
        raise InventoryConflictError()
    prior = _rows(
        session,
        (
            """
            SELECT decision,approver_id FROM enterprise.exception_decisions WHERE tenant_id=:t
            AND exception_id=:id
            """
        ),
        t=actor.tenant_id,
        id=identity,
    )
    if prior:
        if prior[0] != {"decision": decision, "approver_id": actor.actor_id}:
            raise InventoryConflictError()
        return
    session.execute(
        text(
            """
            INSERT INTO enterprise.exception_decisions(tenant_id,
            exception_id,approver_id,decision) VALUES(:t,:id, :a,:d)
            """
        ),
        {"t": actor.tenant_id, "id": identity, "a": actor.actor_id, "d": decision},
    )
    audit(session, actor, "exception_" + decision, identity)


def export_gate(session: Executor, actor: ActorContext, case_id: UUID) -> None:
    lock(session, actor)
    case = _row(
        session,
        "SELECT generation FROM inventory.cases WHERE tenant_id=:t AND id=:id FOR UPDATE",
        t=actor.tenant_id,
        id=case_id,
    )
    for control in _rows(
        session,
        (
            """
            SELECT id,revision,valid_until FROM enterprise.controls WHERE tenant_id=:t AND
            case_id=:id AND required
            """
        ),
        t=actor.tenant_id,
        id=case_id,
    ):
        if control["valid_until"] is not None and control["valid_until"] > now(session):
            continue
        allowed = _rows(
            session,
            """
            SELECT e.id,d.approver_id,u.role FROM enterprise.exceptions e JOIN
            enterprise.exception_decisions d ON d.tenant_id=e.tenant_id AND d.exception_id=e.id
            JOIN enterprise.principals p ON p.tenant_id=d.tenant_id AND p.actor_id=d.approver_id
            JOIN inventory.grants g ON g.tenant_id=p.tenant_id AND g.actor_id=p.actor_id JOIN
            public.users u ON u.tenant_id=p.tenant_id AND u.id=p.actor_id WHERE e.tenant_id=:t
            AND e.control_id=:id AND e.control_revision=:v AND e.case_generation=:g AND
            e.expires_at>clock_timestamp() AND d.decision='approved' AND p.enabled AND g.enabled
            AND 'approver'=ANY(g.duties) AND u.role='approver' FOR SHARE OF g,u,p
            """,
            t=actor.tenant_id,
            id=control["id"],
            v=control["revision"],
            g=case["generation"],
        )
        if not allowed:
            raise InventoryConflictError()


def privacy(session: Executor, actor: ActorContext) -> dict[str, Any]:
    require_actor(session, actor)
    if not {"steward", "approver"}.intersection(inventory.current_grant(session, actor).duties):
        raise InventoryDeniedError()
    return {
        "subjects": _rows(
            session,
            (
                """
                SELECT s.*,count(o.id) AS objects, count(o.embedding) AS vectors FROM
                enterprise.subjects s LEFT JOIN enterprise.personal_objects o ON
                o.tenant_id=s.tenant_id AND o.subject_id=s.id WHERE s.tenant_id=:t GROUP BY
                s.tenant_id,s.id ORDER BY s.created_at
                """
            ),
            t=actor.tenant_id,
        ),
        "holds": _rows(
            session, "SELECT * FROM enterprise.holds WHERE tenant_id=:t", t=actor.tenant_id
        ),
        "requests": _rows(
            session,
            "SELECT * FROM enterprise.erasure_requests WHERE tenant_id=:t",
            t=actor.tenant_id,
        ),
    }


def search_personal(session: Executor, actor: ActorContext, query: str) -> list[dict[str, Any]]:
    require_actor(session, actor, "steward")
    if not 1 <= len(query) <= 120:
        raise InventoryConflictError()
    return _rows(
        session,
        """
        SELECT id,subject_id,kind,content FROM enterprise.personal_objects WHERE tenant_id=:t
        AND search_text @@ plainto_tsquery('simple',:q) LIMIT 50
        """,
        t=actor.tenant_id,
        q=query,
    )


def hold_subject(
    session: Executor, actor: ActorContext, subject: UUID, release: UUID | None = None
) -> UUID:
    lock(session, actor, "approver" if release else "steward")
    _row(
        session,
        "SELECT id FROM enterprise.subjects WHERE tenant_id=:t AND id=:s AND state='active'",
        t=actor.tenant_id,
        s=subject,
    )
    if release:
        held = _row(
            session,
            "SELECT * FROM enterprise.holds WHERE tenant_id=:t AND id=:id AND subject_id=:s",
            t=actor.tenant_id,
            id=release,
            s=subject,
        )
        if held["actor_id"] == actor.actor_id:
            raise InventoryDeniedError()
        session.execute(
            text("UPDATE enterprise.holds SET active=false WHERE tenant_id=:t AND id=:id"),
            {"t": actor.tenant_id, "id": release},
        )
        audit(session, actor, "hold_released", release)
        return release
    identity = uuid4()
    session.execute(
        text(
            """
            INSERT INTO enterprise.holds(tenant_id,id,subject_id,actor_id, reason)
            VALUES(:t,:id,:s,:a,'investigation')
            """
        ),
        {"t": actor.tenant_id, "id": identity, "s": subject, "a": actor.actor_id},
    )
    audit(session, actor, "hold_placed", identity)
    return identity


def request_erasure(session: Executor, actor: ActorContext, subject: UUID) -> UUID:
    lock(session, actor)
    _row(
        session,
        "SELECT id FROM enterprise.subjects WHERE tenant_id=:t AND id=:id AND state='active'",
        t=actor.tenant_id,
        id=subject,
    )
    prior = _rows(
        session,
        (
            """
            SELECT id FROM enterprise.erasure_requests WHERE tenant_id=:t AND subject_id=:s AND
            status='requested'
            """
        ),
        t=actor.tenant_id,
        s=subject,
    )
    if prior:
        return prior[0]["id"]  # type: ignore[no-any-return]
    identity = uuid4()
    session.execute(
        text(
            """
            INSERT INTO enterprise.erasure_requests(tenant_id,id, subject_id,requestor_id)
            VALUES(:t,:id,:s,:a)
            """
        ),
        {"t": actor.tenant_id, "id": identity, "s": subject, "a": actor.actor_id},
    )
    audit(session, actor, "erasure_requested", identity)
    return identity


def erase(
    session: Executor,
    actor: ActorContext,
    identity: UUID,
    tombstone: Callable[[UUID, UUID, UUID], None],
) -> dict[str, Any]:
    lock(session, actor, "steward")
    item = _row(
        session,
        "SELECT * FROM enterprise.erasure_requests WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=identity,
    )
    if item["status"] == "completed":
        return {"status": "completed", "deleted_objects": 0, "subject_id": item["subject_id"]}
    if _rows(
        session,
        "SELECT id FROM enterprise.holds WHERE tenant_id=:t AND subject_id=:s AND active",
        t=actor.tenant_id,
        s=item["subject_id"],
    ):
        raise InventoryConflictError()
    tombstone(actor.tenant_id, item["subject_id"], identity)
    removed = session.execute(
        text("DELETE FROM enterprise.personal_objects WHERE tenant_id=:t AND subject_id=:s"),
        {"t": actor.tenant_id, "s": item["subject_id"]},
    )
    session.execute(
        text("UPDATE enterprise.subjects SET state='erased' WHERE tenant_id=:t AND id=:s"),
        {"t": actor.tenant_id, "s": item["subject_id"]},
    )
    session.execute(
        text(
            """
            UPDATE enterprise.erasure_requests SET status='completed',
            completed_at=clock_timestamp() WHERE tenant_id=:t AND id=:id
            """
        ),
        {"t": actor.tenant_id, "id": identity},
    )
    audit(session, actor, "erasure_completed", identity)
    return {
        "status": "completed",
        "deleted_objects": getattr(removed, "rowcount", 0),
        "subject_id": item["subject_id"],
    }


def request_access(session: Executor, actor: ActorContext, body: AccessRequest) -> UUID:
    lock(session, actor)
    inventory._case(session, actor, body.case_id)
    try:
        bounded_expiry(now(session), body.expires_at, max_seconds=86400)
    except ValueError:
        raise InventoryConflictError() from None
    prior = _rows(
        session,
        "SELECT * FROM enterprise.access_requests WHERE tenant_id=:t AND request_id=:id",
        t=actor.tenant_id,
        id=body.request_id,
    )
    if prior:
        row = prior[0]
        if (
            row["subject_id"],
            row["case_id"],
            row["source_id"],
            row["expires_at"],
            row["reason"],
        ) != (
            actor.actor_id,
            body.case_id,
            body.source_id,
            body.expires_at,
            body.reason,
        ):
            raise InventoryConflictError()
        return row["id"]  # type: ignore[no-any-return]
    identity = uuid4()
    session.execute(
        text(
            """
            INSERT INTO enterprise.access_requests (tenant_id,id,request_id,subject_id,case_id,
            source_id, expires_at,reason) VALUES(:t,:id,:r,:a,:case,:s,:e, :reason)
            """
        ),
        {
            "t": actor.tenant_id,
            "id": identity,
            "r": body.request_id,
            "a": actor.actor_id,
            "case": body.case_id,
            "s": body.source_id,
            "e": body.expires_at,
            "reason": body.reason,
        },
    )
    audit(session, actor, "access_requested", identity)
    return identity


def decide_access(session: Executor, actor: ActorContext, identity: UUID, decision: str) -> None:
    lock(session, actor, "approver")
    item = _row(
        session,
        "SELECT * FROM enterprise.access_requests WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=identity,
    )
    if item["subject_id"] == actor.actor_id:
        raise InventoryDeniedError()
    if item["expires_at"] <= now(session):
        raise InventoryConflictError()
    prior = _rows(
        session,
        "SELECT * FROM enterprise.access_decisions WHERE tenant_id=:t AND request_id=:id",
        t=actor.tenant_id,
        id=identity,
    )
    if prior:
        if prior[0]["approver_id"] != actor.actor_id or prior[0]["decision"] != decision:
            raise InventoryConflictError()
        return
    session.execute(
        text(
            """
            INSERT INTO enterprise.access_decisions(tenant_id,request_id, approver_id,decision)
            VALUES(:t,:id,:a,:d)
            """
        ),
        {"t": actor.tenant_id, "id": identity, "a": actor.actor_id, "d": decision},
    )
    audit(session, actor, "access_" + decision, identity)


def temporary_sources(session: Executor, actor: ActorContext, case_id: UUID) -> tuple[str, ...]:
    lock(session, actor)
    rows = _rows(
        session,
        (
            """
            SELECT r.source_id FROM enterprise.access_requests r JOIN
            enterprise.access_decisions d ON d.tenant_id=r.tenant_id AND d.request_id=r.id JOIN
            enterprise.principals p ON p.tenant_id=d.tenant_id AND p.actor_id=d.approver_id JOIN
            inventory.grants g ON g.tenant_id=p.tenant_id AND g.actor_id=p.actor_id JOIN
            public.users u ON u.tenant_id=p.tenant_id AND u.id=p.actor_id WHERE r.tenant_id=:t
            AND r.subject_id=:a AND r.case_id=:case AND r.expires_at>clock_timestamp() AND
            d.decision='approved' AND p.enabled AND g.enabled AND 'approver'=ANY(g.duties) AND
            u.role='approver' AND NOT EXISTS(SELECT 1 FROM enterprise.access_revocations v WHERE
            v.tenant_id=r.tenant_id AND v.request_id=r.id) UNION SELECT g.source_id FROM
            enterprise.groups g JOIN enterprise.memberships m ON m.tenant_id=g.tenant_id AND
            m.group_id=g.id WHERE m.tenant_id=:t AND m.actor_id=:a AND g.case_id=:case AND NOT
            m.revoked AND m.expires_at>clock_timestamp()
            """
        ),
        t=actor.tenant_id,
        a=actor.actor_id,
        case=case_id,
    )
    return tuple(sorted({r["source_id"] for r in rows}))


def access_state(session: Executor, actor: ActorContext) -> dict[str, Any]:
    require_actor(session, actor)
    manager = inventory.current_grant(session, actor).duties
    filter_ = "" if "approver" in manager or "steward" in manager else " AND r.subject_id=:a"
    return {
        "requests": _rows(
            session,
            (
                """
                SELECT r.*,d.decision,d.approver_id, EXISTS(SELECT 1 FROM
                enterprise.access_revocations v WHERE v.tenant_id=r.tenant_id AND
                v.request_id=r.id) AS revoked FROM enterprise.access_requests r LEFT JOIN
                enterprise.access_decisions d ON d.tenant_id=r.tenant_id AND d.request_id=r.id
                WHERE r.tenant_id=:t
                """
            )
            + filter_
            + " ORDER BY r.created_at DESC",
            t=actor.tenant_id,
            a=actor.actor_id,
        ),
        "groups": _rows(
            session, "SELECT * FROM enterprise.groups WHERE tenant_id=:t", t=actor.tenant_id
        ),
        "memberships": _rows(
            session,
            """
            SELECT * FROM enterprise.memberships WHERE tenant_id=:t AND (actor_id=:a OR
            :manager)
            """,
            t=actor.tenant_id,
            a=actor.actor_id,
            manager="approver" in manager or "steward" in manager,
        ),
        "principals": _rows(
            session,
            "SELECT actor_id,enabled FROM enterprise.principals WHERE tenant_id=:t",
            t=actor.tenant_id,
        )
        if "approver" in manager or "steward" in manager
        else [],
        "reviews": _rows(
            session,
            (
                """
                SELECT * FROM enterprise.access_reviews WHERE tenant_id=:t AND (subject_id=:a OR
                :manager)
                """
            ),
            t=actor.tenant_id,
            a=actor.actor_id,
            manager="approver" in manager,
        ),
    }


def group_member(
    session: Executor,
    actor: ActorContext,
    group: UUID,
    subject: UUID,
    expiry: datetime,
    revoked: bool,
) -> None:
    lock(session, actor, "approver")
    if subject == actor.actor_id:
        raise InventoryDeniedError()
    _row(
        session,
        "SELECT id FROM enterprise.groups WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=group,
    )
    _row(
        session,
        """
        SELECT actor_id FROM enterprise.principals WHERE tenant_id=:t AND actor_id=:a AND
        enabled
        """,
        t=actor.tenant_id,
        a=subject,
    )
    try:
        bounded_expiry(now(session), expiry, max_seconds=86400 * 30)
    except ValueError:
        raise InventoryConflictError() from None
    session.execute(
        text("""
             INSERT INTO enterprise.memberships(tenant_id,group_id,actor_id, expires_at,revoked)
             VALUES(:t,:g,:a,:e,:r) ON CONFLICT(tenant_id, group_id, actor_id) DO UPDATE SET
             expires_at=excluded.expires_at, revoked=excluded.revoked
             """),
        {"t": actor.tenant_id, "g": group, "a": subject, "e": expiry, "r": revoked},
    )
    audit(session, actor, "group_membership_changed", group)


def review_access(
    session: Executor, actor: ActorContext, subject: UUID, snapshot: str, decision: str
) -> None:
    lock(session, actor, "approver")
    if actor.actor_id == subject:
        raise InventoryDeniedError()
    expected = access_snapshot(session, actor, subject)["sha256"]
    if snapshot != expected:
        raise InventoryConflictError()
    if decision == "revoke":
        session.execute(
            text(
                """
                INSERT INTO enterprise.access_revocations(tenant_id,request_id, actor_id) SELECT
                tenant_id,id,:reviewer FROM enterprise.access_requests WHERE tenant_id=:t AND
                subject_id=:a ON CONFLICT DO NOTHING
                """
            ),
            {"t": actor.tenant_id, "a": subject, "reviewer": actor.actor_id},
        )
        session.execute(
            text(
                "UPDATE enterprise.memberships SET revoked=true WHERE tenant_id=:t AND actor_id=:a"
            ),
            {"t": actor.tenant_id, "a": subject},
        )
    identity = uuid4()
    session.execute(
        text(
            """
            INSERT INTO enterprise.access_reviews(tenant_id,id,subject_id,
            reviewer_id,snapshot_sha256,decision) VALUES(:t, :id,:s,:a,:sha, :d)
            """
        ),
        {
            "t": actor.tenant_id,
            "id": identity,
            "s": subject,
            "a": actor.actor_id,
            "sha": snapshot,
            "d": decision,
        },
    )
    audit(session, actor, "access_reviewed", identity)


def access_snapshot(session: Executor, actor: ActorContext, subject: UUID) -> dict[str, Any]:
    lock(session, actor, "approver")
    principal = _row(
        session,
        """
        SELECT p.enabled,g.enabled AS grant_enabled,g.duties, g.restricted_sources,u.role FROM
        enterprise.principals p JOIN inventory.grants g ON g.tenant_id=p.tenant_id AND
        g.actor_id=p.actor_id JOIN public.users u ON u.tenant_id=p.tenant_id AND u.id=p.actor_id
        WHERE p.tenant_id=:t AND p.actor_id=:a
        """,
        t=actor.tenant_id,
        a=subject,
    )
    requests = _rows(
        session,
        (
            """
            SELECT r.id,r.case_id,r.source_id,r.expires_at, (r.expires_at<=clock_timestamp()) AS
            expired, d.decision, d.approver_id, g.enabled AS approver_grant_enabled, g.duties AS
            approver_duties,p.enabled AS approver_enabled, u.role AS approver_role,EXISTS(SELECT
            1 FROM enterprise.access_revocations v WHERE v.tenant_id=r.tenant_id AND
            v.request_id=r.id) AS revoked FROM enterprise.access_requests r LEFT JOIN
            enterprise.access_decisions d ON d.tenant_id=r.tenant_id AND d.request_id=r.id LEFT
            JOIN inventory.grants g ON g.tenant_id=d.tenant_id AND g.actor_id=d.approver_id LEFT
            JOIN enterprise.principals p ON p.tenant_id=d.tenant_id AND p.actor_id=d.approver_id
            LEFT JOIN public.users u ON u.tenant_id=d.tenant_id AND u.id=d.approver_id WHERE
            r.tenant_id=:t AND r.subject_id=:a ORDER BY r.id
            """
        ),
        t=actor.tenant_id,
        a=subject,
    )
    members = _rows(
        session,
        (
            """
            SELECT m.group_id,m.expires_at, (m.expires_at<=clock_timestamp()) AS expired,
            m.revoked, g.source_id,g.case_id,g.entra_group_id FROM enterprise.memberships m JOIN
            enterprise.groups g ON g.tenant_id=m.tenant_id AND g.id=m.group_id WHERE
            m.tenant_id=:t AND m.actor_id=:a ORDER BY m.group_id
            """
        ),
        t=actor.tenant_id,
        a=subject,
    )
    revision = _row(
        session, "SELECT revision FROM enterprise.state WHERE tenant_id=:t", t=actor.tenant_id
    )["revision"]
    value = json.loads(
        json.dumps(
            {
                "requests": requests,
                "memberships": members,
                "principal": principal,
                "coordinator_revision": revision,
            },
            default=str,
        )
    )
    return {"snapshot": value, "sha256": sha(value)}


def revoke_principal(session: Executor, actor: ActorContext, subject: UUID) -> None:
    lock(session, actor, "approver")
    if subject == actor.actor_id:
        raise InventoryDeniedError()
    _row(
        session,
        "SELECT actor_id FROM enterprise.principals WHERE tenant_id=:t AND actor_id=:a",
        t=actor.tenant_id,
        a=subject,
    )
    session.execute(
        text("UPDATE enterprise.principals SET enabled=false WHERE tenant_id=:t AND actor_id=:a"),
        {"t": actor.tenant_id, "a": subject},
    )
    session.execute(
        text("UPDATE inventory.grants SET enabled=false WHERE tenant_id=:t AND actor_id=:a"),
        {"t": actor.tenant_id, "a": subject},
    )
    session.execute(
        text("DELETE FROM inventory.sessions WHERE tenant_id=:t AND actor_id=:a"),
        {"t": actor.tenant_id, "a": subject},
    )
    session.execute(
        text("UPDATE enterprise.memberships SET revoked=true WHERE tenant_id=:t AND actor_id=:a"),
        {"t": actor.tenant_id, "a": subject},
    )
    session.execute(
        text("""
             INSERT INTO enterprise.access_revocations(tenant_id,request_id, actor_id) SELECT
             tenant_id,id,:reviewer FROM enterprise.access_requests WHERE tenant_id=:t AND
             subject_id=:a ON CONFLICT DO NOTHING
             """),
        {"t": actor.tenant_id, "a": subject, "reviewer": actor.actor_id},
    )
    audit(session, actor, "principal_revoked", subject)


def retention_sweep(session: Executor, actor: ActorContext) -> list[UUID]:
    lock(session, actor, "steward")
    due = _rows(
        session,
        (
            """
            SELECT id FROM enterprise.subjects WHERE tenant_id=:t AND state='active' AND
            retention_until<=clock_timestamp() ORDER BY id LIMIT 100
            """
        ),
        t=actor.tenant_id,
    )
    return [request_erasure(session, actor, row["id"]) for row in due]


def operations(session: Executor, actor: ActorContext) -> dict[str, Any]:
    require_actor(session, actor)
    metrics = _row(
        session,
        (
            """
            SELECT count(*) AS total, count(*) FILTER(WHERE status='succeeded') AS succeeded,
            count(*) FILTER(WHERE status='dead') AS dead, count(*) FILTER(WHERE status='queued'
            AND created_at<clock_timestamp()-interval '5 minutes') AS overdue, count(*)
            FILTER(WHERE status='succeeded' AND finished_at-created_at<=interval '120 seconds')
            AS within_slo, max(extract(epoch FROM (clock_timestamp()-created_at))) FILTER(WHERE
            status='queued') AS oldest_queued_seconds FROM public.jobs WHERE tenant_id=:t AND
            kind IN ('inventory_recompute','enterprise_assurance') AND
            created_at>clock_timestamp()-interval '30 days'
            """
        ),
        t=actor.tenant_id,
    )
    completed = metrics["succeeded"] + metrics["dead"]
    metrics.update(
        {
            "window_days": 30,
            "slo_target": 0.99,
            "latency_target_seconds": 120,
            "observed_success_ratio": None if not completed else metrics["succeeded"] / completed,
            "observed_timely_ratio": None if not completed else metrics["within_slo"] / completed,
        }
    )
    alerts = []
    if metrics["dead"]:
        alerts.append({"code": "dead_jobs", "severity": "high", "count": metrics["dead"]})
    if metrics["overdue"]:
        alerts.append({"code": "queue_delay", "severity": "medium", "count": metrics["overdue"]})
    return {
        "metrics": metrics,
        "alerts": alerts,
        "incidents": _rows(
            session,
            "SELECT * FROM enterprise.incidents WHERE tenant_id=:t ORDER BY created_at DESC",
            t=actor.tenant_id,
        ),
        "recoveries": _rows(
            session,
            (
                """
                SELECT id,kind,passed,manifest_sha256,created_at FROM enterprise.recovery_runs
                WHERE tenant_id=:t ORDER BY created_at DESC
                """
            ),
            t=actor.tenant_id,
        ),
    }


def create_incident(session: Executor, actor: ActorContext, code: str, severity: str) -> UUID:
    lock(session, actor, "steward")
    if code not in {
        "dead_jobs",
        "queue_delay",
        "backup_restore",
        "access_incident",
    } or severity not in {"low", "medium", "high"}:
        raise InventoryConflictError()
    existing = _rows(
        session,
        (
            """
            SELECT id FROM enterprise.incidents WHERE tenant_id=:t AND code=:code AND
            status<>'closed'
            """
        ),
        t=actor.tenant_id,
        code=code,
    )
    if existing:
        return existing[0]["id"]  # type: ignore[no-any-return]
    identity = uuid4()
    session.execute(
        text(
            """
            INSERT INTO enterprise.incidents(tenant_id,id,code,severity, owner_id)
            VALUES(:t,:id,:c,:s,:a)
            """
        ),
        {"t": actor.tenant_id, "id": identity, "c": code, "s": severity, "a": actor.actor_id},
    )
    audit(session, actor, "incident_opened", identity)
    return identity


def incident_action(
    session: Executor,
    actor: ActorContext,
    identity: UUID,
    revision: int,
    action: str,
    recovery_id: UUID | None,
) -> None:
    lock(session, actor, "approver" if action == "close" else "steward")
    item = _row(
        session,
        "SELECT * FROM enterprise.incidents WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=identity,
    )
    if item["revision"] != revision or item["status"] == "closed":
        raise InventoryConflictError()
    if action == "recover":
        if recovery_id is None:
            raise InventoryConflictError()
        recovery = _row(
            session,
            "SELECT * FROM enterprise.recovery_runs WHERE tenant_id=:t AND id=:id",
            t=actor.tenant_id,
            id=recovery_id,
        )
        expected_kind = {
            "backup_restore": "postgres_restore",
            "dead_jobs": "worker_recovery",
            "queue_delay": "worker_recovery",
            "access_incident": "access_review",
        }[item["code"]]
        if (
            not recovery["passed"]
            or recovery["kind"] != expected_kind
            or recovery["created_at"] < item["created_at"]
        ):
            raise InventoryConflictError()
        finished = recovery["receipt"].get("restored_at") or recovery["receipt"].get("completed_at")
        if finished is None or datetime.fromisoformat(finished) < item["created_at"]:
            raise InventoryConflictError()
        status = "recovered"
    elif action == "close":
        if item["owner_id"] == actor.actor_id:
            raise InventoryDeniedError()
        if item["status"] != "recovered":
            raise InventoryConflictError()
        status = "closed"
        recovery_id = item["recovery_id"]
    else:
        raise InventoryConflictError()
    session.execute(
        text(
            """
            UPDATE enterprise.incidents SET status=:s,revision=revision+1, recovery_id=:r WHERE
            tenant_id=:t AND id=:id
            """
        ),
        {"t": actor.tenant_id, "id": identity, "s": status, "r": recovery_id},
    )
    audit(session, actor, "incident_" + status, identity)


def create_release(session: Session, actor: ActorContext, config: ReleaseConfig) -> dict[str, Any]:
    lock(session, actor, "steward")
    prior = _rows(
        session,
        (
            """
            SELECT id,job_id,config_sha256 FROM enterprise.releases WHERE tenant_id=:t AND
            config_sha256=:sha
            """
        ),
        t=actor.tenant_id,
        sha=config.sha256,
    )
    if prior:
        return prior[0]
    identity = uuid4()
    job = enqueue(
        session,
        actor,
        kind=EVAL_KIND,
        idempotency_key="enterprise-" + config.sha256,
        payload=JobPayload.from_mapping({"release_id": str(identity)}),
    )
    session.execute(
        text(
            """
            INSERT INTO enterprise.releases(tenant_id,id,author_id,config, config_sha256,job_id)
            VALUES(:t,:id,:a,CAST(:c AS jsonb),:sha, :j)
            """
        ),
        {
            "t": actor.tenant_id,
            "id": identity,
            "a": actor.actor_id,
            "c": config.model_dump_json(),
            "sha": config.sha256,
            "j": job.id,
        },
    )
    audit(session, actor, "release_requested", identity)
    return {"id": identity, "job_id": job.id, "config_sha256": config.sha256}


def publish_evaluation(
    session: FencedSession,
    actor: ActorContext,
    identity: UUID,
    report: AssuranceReport,
    job_id: UUID,
) -> None:
    lock(session, actor, "steward")
    release = _row(
        session,
        "SELECT * FROM enterprise.releases WHERE tenant_id=:t AND id=:id",
        t=actor.tenant_id,
        id=identity,
    )
    if release["job_id"] != job_id or release["config_sha256"] != report.config_sha256:
        raise InventoryConflictError()
    prior = _rows(
        session,
        """
        SELECT report_sha256 FROM enterprise.evaluations WHERE tenant_id=:t AND release_id=:id
        """,
        t=actor.tenant_id,
        id=identity,
    )
    if prior:
        if prior[0]["report_sha256"] != report.sha256:
            raise InventoryConflictError()
        return
    session.execute(
        text(
            """
            INSERT INTO enterprise.evaluations(tenant_id,release_id,report,
            report_sha256,passed) VALUES(:t,:id,CAST(:r AS jsonb),:sha, :passed)
            """
        ),
        {
            "t": actor.tenant_id,
            "id": identity,
            "r": report.model_dump_json(),
            "sha": report.sha256,
            "passed": report.passed,
        },
    )
    audit(session, actor, "release_evaluated", identity)


def releases(session: Executor, actor: ActorContext) -> dict[str, Any]:
    require_actor(session, actor)
    active = _row(
        session,
        "SELECT active_release_id FROM enterprise.state WHERE tenant_id=:t",
        t=actor.tenant_id,
    )
    rows = _rows(
        session,
        """
        SELECT r.*,e.report,e.report_sha256,e.passed,d.approver_id, j.status AS job_status FROM
        enterprise.releases r LEFT JOIN enterprise.evaluations e ON e.tenant_id=r.tenant_id AND
        e.release_id=r.id LEFT JOIN enterprise.release_decisions d ON d.tenant_id=r.tenant_id
        AND d.release_id=r.id JOIN public.jobs j ON j.tenant_id=r.tenant_id AND j.id=r.job_id
        WHERE r.tenant_id=:t ORDER BY r.created_at DESC
        """,
        t=actor.tenant_id,
    )
    return {
        "items": rows,
        "active_release_id": active["active_release_id"],
        "suite_version": SUITE_VERSION,
        "baseline": "strict-template-v1",
    }


def approve_release(
    session: Executor, actor: ActorContext, identity: UUID, config_sha: str, report_sha: str
) -> None:
    lock(session, actor, "approver")
    item = _row(
        session,
        """
        SELECT r.*,e.report,e.report_sha256,e.passed FROM enterprise.releases r JOIN
        enterprise.evaluations e ON e.tenant_id=r.tenant_id AND e.release_id=r.id WHERE
        r.tenant_id=:t AND r.id=:id
        """,
        t=actor.tenant_id,
        id=identity,
    )
    if item["author_id"] == actor.actor_id:
        raise InventoryDeniedError()
    report = AssuranceReport.model_validate(item["report"])
    config = ReleaseConfig.model_validate(item["config"])
    if (
        (config_sha, report_sha) != (config.sha256, report.sha256)
        or not report.passed
        or report.fixture_sha256 != assurance_fixture_digest()
        or not item["passed"]
        or report.suite_version != SUITE_VERSION
        or report.fixture_sha256 != assurance_fixture_digest()
        or config.profile not in {"strict-template-v1", "strict-template-v2"}
    ):
        raise InventoryConflictError()
    prior = _rows(
        session,
        (
            """
            SELECT approver_id FROM enterprise.release_decisions WHERE tenant_id=:t AND
            release_id=:id
            """
        ),
        t=actor.tenant_id,
        id=identity,
    )
    if prior and prior[0]["approver_id"] != actor.actor_id:
        raise InventoryConflictError()
    session.execute(
        text(
            """
            INSERT INTO enterprise.release_decisions(tenant_id,release_id,
            approver_id,config_sha256,report_sha256) VALUES(:t, :id,:a,:c, :r) ON CONFLICT DO
            NOTHING
            """
        ),
        {
            "t": actor.tenant_id,
            "id": identity,
            "a": actor.actor_id,
            "c": config_sha,
            "r": report_sha,
        },
    )
    session.execute(
        text("UPDATE enterprise.state SET active_release_id=:id WHERE tenant_id=:t"),
        {"t": actor.tenant_id, "id": identity},
    )
    audit(session, actor, "release_activated", identity)


def active_release(session: Executor, actor: ActorContext) -> ReleaseConfig:
    lock(session, actor)
    state = _row(
        session,
        "SELECT active_release_id FROM enterprise.state WHERE tenant_id=:t",
        t=actor.tenant_id,
    )
    if state["active_release_id"] is None:
        return ReleaseConfig(profile="strict-template-v1")
    item = _row(
        session,
        (
            """
            SELECT r.config,r.config_sha256,e.report,e.report_sha256, e.passed,d.approver_id,
            d.config_sha256 AS approved_config, d.report_sha256 AS
            approved_report,u.role,g.enabled,g.duties, p.enabled AS principal_enabled FROM
            enterprise.releases r JOIN enterprise.evaluations e ON e.tenant_id=r.tenant_id AND
            e.release_id=r.id JOIN enterprise.release_decisions d ON d.tenant_id=r.tenant_id AND
            d.release_id=r.id JOIN public.users u ON u.tenant_id=d.tenant_id AND
            u.id=d.approver_id JOIN inventory.grants g ON g.tenant_id=u.tenant_id AND
            g.actor_id=u.id JOIN enterprise.principals p ON p.tenant_id=u.tenant_id AND
            p.actor_id=u.id WHERE r.tenant_id=:t AND r.id=:id FOR SHARE OF g,u,p
            """
        ),
        t=actor.tenant_id,
        id=state["active_release_id"],
    )
    config = ReleaseConfig.model_validate(item["config"])
    report = AssuranceReport.model_validate(item["report"])
    if (
        not item["enabled"]
        or not item["principal_enabled"]
        or item["role"] != "approver"
        or "approver" not in item["duties"]
        or not report.passed
        or report.fixture_sha256 != assurance_fixture_digest()
        or not item["passed"]
        or report.config_sha256 != config.sha256
        or config.sha256 != item["approved_config"]
        or report.sha256 != item["approved_report"]
        or config.profile not in {"strict-template-v1", "strict-template-v2"}
    ):
        raise InventoryConflictError()
    return config


def pack_snapshot(session: Executor, actor: ActorContext) -> dict[str, Any]:
    lock(session, actor, "steward")
    events = _rows(
        session,
        (
            """
            SELECT tenant_id,actor_id,event,resource_id,revision,
            previous_sha256,sha256,created_at FROM enterprise.audit WHERE tenant_id=:t ORDER BY
            sequence
            """
        ),
        t=actor.tenant_id,
    )
    history = _rows(
        session,
        (
            """
            SELECT id,revision,sha256 FROM enterprise.control_history WHERE tenant_id=:t ORDER
            BY id,revision
            """
        ),
        t=actor.tenant_id,
    )
    approvals = _rows(
        session,
        (
            """
            SELECT case_id,revision,sha256,actor_id,decision FROM inventory.approvals WHERE
            tenant_id=:t ORDER BY case_id, revision
            """
        ),
        t=actor.tenant_id,
    )
    revisions = _rows(
        session,
        (
            """
            SELECT case_id,revision,sha256 FROM inventory.revisions WHERE tenant_id=:t ORDER BY
            case_id,revision
            """
        ),
        t=actor.tenant_id,
    )
    data = {
        "schema": "evidenceguard.audit-pack.v1",
        "tenant_id": str(actor.tenant_id),
        "created_at": now(session).isoformat(),
        "events": events,
        "control_history": history,
        "decision_revisions": revisions,
        "approvals": approvals,
    }
    result: dict[str, Any] = json.loads(
        json.dumps(
            data,
            default=lambda v: v.astimezone(UTC).isoformat() if isinstance(v, datetime) else str(v),
        )
    )
    return result


def release_authority(session: Executor, actor: ActorContext) -> dict[str, Any]:
    config = active_release(session, actor)
    state = _row(
        session,
        "SELECT active_release_id FROM enterprise.state WHERE tenant_id=:t",
        t=actor.tenant_id,
    )
    return {
        "active_release_id": None
        if state["active_release_id"] is None
        else str(state["active_release_id"]),
        "config_sha256": config.sha256,
        "profile": config.profile,
    }


def check_release_authority(
    session: Executor, actor: ActorContext, expected: dict[str, Any]
) -> None:
    if release_authority(session, actor) != expected:
        raise InventoryConflictError()


def prepare_erasure(session: Executor, actor: ActorContext, subject: UUID, request: UUID) -> UUID:
    lock(session, actor, "steward")
    state = _row(
        session, "SELECT journal_id FROM enterprise.state WHERE tenant_id=:t", t=actor.tenant_id
    )
    return state["journal_id"]  # type: ignore[no-any-return]


def control_artifact(
    session: Executor, actor: ActorContext, control: UUID, revision: int
) -> dict[str, Any]:
    require_actor(session, actor, "steward")
    row = _row(
        session,
        """
        SELECT body FROM enterprise.control_history WHERE tenant_id=:t AND id=:id AND
        revision=:r
        """,
        t=actor.tenant_id,
        id=control,
        r=revision,
    )
    reference = row["body"].get("evidence")
    if reference is None:
        raise InventoryDeniedError()
    result = _row(
        session,
        (
            """
            SELECT source_id,sha256,content FROM enterprise.control_artifacts WHERE tenant_id=:t
            AND sha256=:sha
            """
        ),
        t=actor.tenant_id,
        sha=reference["sha256"],
    )
    if hashlib.sha256(result["content"].encode()).hexdigest() != reference["sha256"]:
        raise InventoryConflictError()
    return {**result, "classification": "restricted", "control_id": control, "revision": revision}


def restore_principal(session: Executor, actor: ActorContext, subject: UUID) -> None:
    lock(session, actor, "approver")
    if actor.actor_id == subject:
        raise InventoryDeniedError()
    _row(
        session,
        "SELECT actor_id FROM enterprise.principals WHERE tenant_id=:t AND actor_id=:a",
        t=actor.tenant_id,
        a=subject,
    )
    session.execute(
        text("UPDATE enterprise.principals SET enabled=true WHERE tenant_id=:t AND actor_id=:a"),
        {"t": actor.tenant_id, "a": subject},
    )
    session.execute(
        text("UPDATE inventory.grants SET enabled=true WHERE tenant_id=:t AND actor_id=:a"),
        {"t": actor.tenant_id, "a": subject},
    )
    audit(session, actor, "principal_baseline_restored", subject)
