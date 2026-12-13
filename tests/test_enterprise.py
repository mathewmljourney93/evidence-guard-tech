"""Enterprise policies run against the real API, PostgreSQL and durable worker."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from evidenceguard_api.database import AppDatabase
from evidenceguard_api.enterprise_admin import generate_keys
from evidenceguard_api.inventory_app import create_inventory_app
from evidenceguard_observability.audit_signing import AuditVerificationError, verify_pack
from evidenceguard_persistence import enterprise as ent
from evidenceguard_persistence import inventory as inv
from evidenceguard_persistence.db import create_session_factory
from evidenceguard_persistence.migration_config import alembic_config
from evidenceguard_worker.registry import HandlerRegistry
from evidenceguard_worker.review_wiring import build_enterprise_handler, build_inventory_handler
from evidenceguard_worker.runtime import DatabaseJobStore, run_worker

pytestmark = pytest.mark.integration


@pytest.fixture
def enterprise(
    empty_database: Engine, test_database_url: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Engine, sessionmaker[Session]]]:
    with empty_database.begin() as connection:
        connection.execute(text("DROP SCHEMA IF EXISTS enterprise CASCADE"))
        connection.execute(text("DROP SCHEMA IF EXISTS inventory CASCADE"))
    command.upgrade(alembic_config(database_url=test_database_url), "head")
    factory = create_session_factory(empty_database)
    inv.migrate_inventory(factory)
    inv.seed_workspace(factory)
    ent.migrate(factory)
    ent.seed(factory)
    monkeypatch.setenv("EG_ENTERPRISE", "1")
    monkeypatch.setenv("EG_ENTERPRISE_SIGNING_KEY", str(tmp_path / "signing.pem"))
    monkeypatch.setenv("EG_ENTERPRISE_VERIFY_KEY", str(tmp_path / "audit.pub"))
    monkeypatch.setenv("EG_PRIVACY_LEDGER_DIR", str(tmp_path / "erasure-ledger"))
    monkeypatch.setenv("EG_ENTERPRISE_BACKUP_KEY", str(tmp_path / "backup.key"))
    monkeypatch.setenv("EG_PRIVACY_CHECKPOINT_DIR", str(tmp_path / "checkpoints"))
    generate_keys()
    drain(factory, 12)
    try:
        yield empty_database, factory
    finally:
        with empty_database.begin() as connection:
            connection.execute(text("DROP SCHEMA IF EXISTS enterprise CASCADE"))
            connection.execute(text("DROP SCHEMA IF EXISTS inventory CASCADE"))


def drain(factory: sessionmaker[Session], count: int) -> None:
    registry = HandlerRegistry(
        [
            (inv.KIND, build_inventory_handler(factory)),
            (ent.EVAL_KIND, build_enterprise_handler(factory)),
        ]
    )
    for _ in range(count):
        run_worker(DatabaseJobStore(factory), registry, once=True)


def client(engine: Engine, persona: str = "planner") -> TestClient:
    result = TestClient(
        create_inventory_app(
            database=AppDatabase(engine_factory=lambda: engine), demo=True, enterprise=True
        ),
        headers={"X-Inventory-Action": "1"},
    )
    assert result.post("/v1/inventory/session", json={"persona": persona}).status_code == 200
    return result


P = "/v1/inventory/enterprise"


def test_controls_block_actual_export_and_exact_exception(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, _factory = enterprise
    with (
        client(engine) as planner,
        client(engine, "steward") as steward,
        client(engine, "approver") as approver,
    ):
        control = steward.get(P + "/controls").json()["items"][0]
        case = planner.get("/v1/inventory/cases/" + control["case_id"]).json()
        release = {"revision": case["revision"], "sha256": case["revision_sha256"]}
        assert (
            approver.post(
                f"/v1/inventory/cases/{case['id']}/decision",
                json={**release, "decision": "approved", "comment": ""},
            ).status_code
            == 200
        )
        assert (
            planner.post(f"/v1/inventory/cases/{case['id']}/export", json=release).status_code
            == 200
        )
        body = {
            "revision": control["revision"],
            "policy_version": 1,
            "evidence": None,
            "remediation": "open",
        }
        assert planner.post(P + f"/controls/{control['id']}", json=body).status_code == 403
        artifact_path = P + f"/controls/{control['id']}/evidence?revision=1"
        assert planner.get(artifact_path).status_code == 403
        original = steward.get(artifact_path)
        assert original.status_code == 200
        invalid = {
            **body,
            "evidence": {
                "source_id": "supplier-security-evidence",
                "sha256": "a" * 64,
                "valid_until": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
            },
            "artifact_text": "Synthetic text with a mismatched hash",
        }
        assert steward.post(P + f"/controls/{control['id']}", json=invalid).status_code == 409
        changed = steward.post(P + f"/controls/{control['id']}", json=body)
        assert steward.get(artifact_path).json() == original.json()
        assert steward.get(P + f"/controls/{control['id']}/evidence?revision=2").status_code == 403
        assert changed.status_code == 200, changed.text
        assert (
            planner.post(f"/v1/inventory/cases/{case['id']}/export", json=release).status_code
            == 409
        )
        request = {
            "control_id": control["id"],
            "control_revision": 2,
            "case_generation": case["generation"],
            "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            "reason": "replacement_pending",
            "request_id": str(uuid4()),
        }
        created = steward.post(P + "/exceptions", json=request)
        assert created.status_code == 201, created.text
        identity = created.json()["id"]
        assert (
            steward.post(
                P + f"/exceptions/{identity}/decision", json={"decision": "approved"}
            ).status_code
            == 403
        )
        assert (
            approver.post(
                P + f"/exceptions/{identity}/decision", json={"decision": "approved"}
            ).status_code
            == 200
        )
        assert (
            planner.post(f"/v1/inventory/cases/{case['id']}/export", json=release).status_code
            == 200
        )
        assert (
            steward.post(
                P + f"/controls/{control['id']}", json={**body, "revision": 2, "policy_version": 2}
            ).status_code
            == 200
        )
        assert (
            planner.post(f"/v1/inventory/cases/{case['id']}/export", json=release).status_code
            == 409
        )


def test_privacy_holds_erasure_and_minimised_signed_pack(
    enterprise: tuple[Engine, sessionmaker[Session]], monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    engine, _factory = enterprise
    with (
        client(engine) as planner,
        client(engine, "steward") as steward,
        client(engine, "approver") as approver,
    ):
        assert planner.get(P + "/privacy").status_code == 403
        found = steward.get(P + "/privacy/search", params={"q": "person0"})
        assert found.status_code == 200, found.text
        subjects = steward.get(P + "/privacy").json()["subjects"]
        subject = subjects[0]["id"]
        hold = steward.post(P + f"/privacy/{subject}/holds", json={}).json()["id"]
        request = steward.post(P + f"/privacy/{subject}/erasure").json()["id"]
        assert steward.post(P + f"/erasure/{request}/complete").status_code == 409
        assert (
            steward.post(P + f"/privacy/{subject}/holds", json={"release_id": hold}).status_code
            == 403
        )
        assert (
            approver.post(P + f"/privacy/{subject}/holds", json={"release_id": hold}).status_code
            == 200
        )
        removed = steward.post(P + f"/erasure/{request}/complete")
        assert removed.status_code == 200, removed.text
        assert removed.json()["deleted_objects"] == 3
        erased = next(
            s for s in steward.get(P + "/privacy").json()["subjects"] if s["id"] == subject
        )
        assert erased["objects"] == 0 and erased["vectors"] == 0 and erased["state"] == "erased"
        assert list(
            (
                Path(os.environ["EG_PRIVACY_LEDGER_DIR"])
                / steward.get("/v1/inventory/me").json()["tenant_id"]
            ).glob("*.json")
        )
        packed = steward.post(P + "/audit-pack")
        assert packed.status_code == 200, packed.text
        assert b"example.invalid" not in packed.content and b"person0" not in packed.content
        public = Path(os.environ["EG_ENTERPRISE_VERIFY_KEY"]).read_bytes()
        assert verify_pack(packed.json(), public)["verified"]
        bad = packed.json()
        bad["snapshot"]["events"].pop()
        with pytest.raises(AuditVerificationError):
            verify_pack(bad, public)
        assert planner.post(P + "/audit-pack").status_code == 403


def test_temporary_access_actual_evidence_and_revocation(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, _factory = enterprise
    with client(engine) as planner, client(engine, "approver") as approver:
        case = planner.get("/v1/inventory/cases").json()["items"][0]
        target = f"/v1/inventory/cases/{case['id']}/evidence/supplier-record"
        params = {"revision": case["revision"], "sha256": case["revision_sha256"]}
        assert planner.get(target, params=params).status_code == 403
        body = {
            "case_id": case["id"],
            "source_id": "supplier-record",
            "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            "reason": "supplier_review",
            "request_id": str(uuid4()),
        }
        created = planner.post(P + "/access/requests", json=body)
        assert created.status_code == 201, created.text
        identity = created.json()["id"]
        assert (
            approver.post(
                P + f"/access/{identity}/decision", json={"decision": "approved"}
            ).status_code
            == 200
        )
        allowed = planner.get(target, params=params)
        assert allowed.status_code == 200, allowed.text
        actor = planner.get("/v1/inventory/me").json()["actor_id"]
        snapshot = approver.get(P + f"/access/{actor}/snapshot").json()
        reviewed = approver.post(
            P + "/access/reviews",
            json={"subject_id": actor, "snapshot_sha256": snapshot["sha256"], "decision": "revoke"},
        )
        assert reviewed.status_code == 200, reviewed.text
        assert planner.get(target, params=params).status_code == 403
        assert approver.post(P + f"/principals/{actor}/revoke").status_code == 200
        assert planner.get("/v1/inventory/cases").status_code in (401, 403)


def test_ai_release_gate_and_actual_worker_binding(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = enterprise
    with (
        client(engine, "steward") as steward,
        client(engine, "approver") as approver,
        client(engine) as planner,
    ):
        bad = steward.post(P + "/releases", json={"profile": "unsafe-test-fixture"})
        assert bad.status_code == 202, bad.text
        good = steward.post(P + "/releases", json={"profile": "strict-template-v2"})
        assert good.status_code == 202, good.text
        drain(factory, 2)
        reports = steward.get(P + "/releases").json()["items"]
        assert len(reports) == 2
        for item in reports:
            decision = {
                "config_sha256": item["config_sha256"],
                "report_sha256": item["report_sha256"],
            }
            response = approver.post(P + f"/releases/{item['id']}/approve", json=decision)
            assert response.status_code == (200 if item["passed"] else 409), response.text
        case = planner.get("/v1/inventory/cases").json()["items"][0]
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/delay",
                json={
                    "expected_generation": case["generation"],
                    "lead_days": 14,
                    "request_id": str(uuid4()),
                },
            ).status_code
            == 202
        )
        drain(factory, 3)
        with engine.connect() as connection:
            model = connection.execute(
                text(
                    """
                    SELECT body FROM inventory.revisions WHERE case_id=:id ORDER BY revision
                    DESC LIMIT 1
                    """
                ),
                {"id": UUID(case["id"])},
            ).scalar_one()
        assert json.loads(model)["explanation_model"] == "strict-template-v2"


def test_enterprise_migration_replay_and_foreign_tenant(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = enterprise
    ent.migrate(factory)
    with client(engine) as planner:
        assert planner.get(P + "/readyz").status_code == 200
        unknown = str(uuid4())
        assert planner.post(P + f"/privacy/{unknown}/erasure").status_code == 403
        assert (
            planner.post(
                P + "/access/requests",
                json={
                    "source_id": "anything",
                    "expires_at": datetime.now(UTC).isoformat(),
                    "reason": "supplier_review",
                    "request_id": str(uuid4()),
                },
            ).status_code
            == 422
        )


def test_encrypted_restore_preserves_history_and_replays_external_erasure(
    enterprise: tuple[Engine, sessionmaker[Session]],
    test_database_url: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    from cryptography.exceptions import InvalidTag
    from sqlalchemy import create_engine

    from evidenceguard_domain.context import ActorContext, Role
    from evidenceguard_persistence.accounts import demo_tenant_id
    from evidenceguard_worker.enterprise_ops import backup, record, restore

    engine, factory = enterprise
    if not os.environ.get("EG_POSTGRES_BIN"):
        local = Path(__file__).resolve().parents[1] / ".local/pgroot/usr/lib/postgresql/17/bin"
        if local.exists():
            monkeypatch.setenv("EG_POSTGRES_BIN", str(local))
    tenant = demo_tenant_id(inv.DEMO_SLUG)
    target_name = "eg_" + uuid4().hex[:10] + "_restore_test"
    admin = create_engine(test_database_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.exec_driver_sql('CREATE DATABASE "' + target_name + '"')
    target = test_database_url.set(database=target_name)
    path = tmp_path / "encrypted.pgbackup"
    key = Path(os.environ["EG_ENTERPRISE_BACKUP_KEY"]).read_bytes()
    public = Path(os.environ["EG_ENTERPRISE_VERIFY_KEY"]).read_bytes()
    ledger = Path(os.environ["EG_PRIVACY_LEDGER_DIR"]) / str(tenant)
    try:
        with client(engine, "steward") as steward, client(engine, "approver") as approver:
            case = steward.get("/v1/inventory/cases").json()["items"][0]
            assert (
                approver.post(
                    f"/v1/inventory/cases/{case['id']}/decision",
                    json={
                        "revision": case["revision"],
                        "sha256": case["revision_sha256"],
                        "decision": "approved",
                        "comment": "",
                    },
                ).status_code
                == 200
            )
            incident = steward.post(
                P + "/incidents", json={"code": "backup_restore", "severity": "medium"}
            ).json()["id"]
            from sqlalchemy.exc import DBAPIError

            from evidenceguard_observability.privacy_ledger import read_tombstones
            from evidenceguard_persistence.db import transaction
            from evidenceguard_worker import enterprise_ops as ops

            other_subject = steward.get(P + "/privacy").json()["subjects"][1]["id"]
            concurrent_request = UUID(
                steward.post(P + f"/privacy/{other_subject}/erasure").json()["id"]
            )
            eraser = ActorContext(
                tenant_id=tenant, actor_id=inv.PERSONAS["steward"][0], role=Role.REVIEWER
            )
            journal_read = read_tombstones
            concurrent_erase_blocked = []

            def race_after_journal_read(*args: Any, **kwargs: Any) -> Any:
                markers = journal_read(*args, **kwargs)
                with pytest.raises(DBAPIError) as denied, transaction(factory) as live:
                    live.execute(text("SET LOCAL lock_timeout='100ms'"))
                    ent.erase(live, eraser, concurrent_request, lambda *_: None)
                assert getattr(denied.value.orig, "sqlstate", None) == "55P03"
                concurrent_erase_blocked.append(True)
                return markers

            monkeypatch.setattr(ops, "read_tombstones", race_after_journal_read)
            proof = backup(factory, test_database_url, tenant, path, key)
            assert proof["sha256"] and b"person0@example.invalid" not in path.read_bytes()
            subject = steward.get(P + "/privacy").json()["subjects"][0]["id"]
            request = steward.post(P + f"/privacy/{subject}/erasure").json()["id"]
            result = steward.post(P + f"/erasure/{request}/complete")
            assert result.status_code == 200, result.text
            receipt = restore(path, key, target, test_database_url, tenant, public, ledger)
            assert receipt["passed"] and receipt["applied_erasure_markers"] == 1
            assert receipt["verified_enterprise_tenants"] == 1
            assert concurrent_erase_blocked == [True]
            # The restore receipt releases its source coordination lock; later erasures
            # proceed normally and require replay before any later promotion.
            assert steward.post(P + f"/erasure/{concurrent_request}/complete").status_code == 200
            restored = create_engine(target)
            with restored.connect() as connection:
                assert (
                    connection.execute(
                        text(
                            "SELECT count(*) FROM enterprise.personal_objects WHERE subject_id=:s"
                        ),
                        {"s": UUID(subject)},
                    ).scalar_one()
                    == 0
                )
                assert (
                    connection.execute(
                        text("SELECT count(*) FROM inventory.approvals")
                    ).scalar_one()
                    == 1
                )
            restored.dispose()
            actor = ActorContext(
                tenant_id=tenant, actor_id=inv.PERSONAS["steward"][0], role=Role.REVIEWER
            )
            recovery = record(factory, actor, receipt)
            assert (
                steward.post(
                    P + f"/incidents/{incident}/action",
                    json={"revision": 1, "action": "recover", "recovery_id": str(recovery)},
                ).status_code
                == 200
            )
            assert (
                approver.post(
                    P + f"/incidents/{incident}/action", json={"revision": 2, "action": "close"}
                ).status_code
                == 200
            )
            with pytest.raises(ValueError, match="disposable_restore_target_required"):
                restore(path, key, test_database_url, test_database_url, tenant, public, ledger)
            with pytest.raises(InvalidTag):
                restore(path, b"0" * 32, target, test_database_url, tenant, public, ledger)
    finally:
        with admin.connect() as connection:
            connection.exec_driver_sql('DROP DATABASE "' + target_name + '" WITH (FORCE)')
        admin.dispose()


def test_journal_completeness_and_rollback_reconciliation(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    import os

    from evidenceguard_domain.context import ActorContext, Role
    from evidenceguard_observability.privacy_ledger import read_tombstones, update
    from evidenceguard_persistence.db import transaction
    from evidenceguard_worker.enterprise_ops import reconcile_live

    engine, factory = enterprise
    with client(engine, "steward") as steward:
        identity = steward.get("/v1/inventory/me").json()
        tenant = UUID(identity["tenant_id"])
        actor = ActorContext(
            tenant_id=tenant, actor_id=UUID(identity["actor_id"]), role=Role.REVIEWER
        )
        subject = UUID(steward.get(P + "/privacy").json()["subjects"][0]["id"])
        request = UUID(steward.post(P + f"/privacy/{subject}/erasure").json()["id"])
        with engine.connect() as connection:
            journal = connection.execute(
                text("SELECT journal_id FROM enterprise.state WHERE tenant_id=:t"), {"t": tenant}
            ).scalar_one()

        def prepare(t: UUID, s: UUID, r: UUID) -> None:
            update(t, s, r, journal, "prepared")

        with (
            pytest.raises(RuntimeError, match="forced_database_rollback"),
            transaction(factory) as session,
        ):
            ent.erase(session, actor, request, prepare)
            raise RuntimeError("forced_database_rollback")
        state = next(
            s for s in steward.get(P + "/privacy").json()["subjects"] if s["id"] == str(subject)
        )
        assert state["state"] == "active" and state["objects"] == 3
        hold = steward.post(P + f"/privacy/{subject}/holds", json={})
        assert hold.status_code == 200
        folder = Path(os.environ["EG_PRIVACY_LEDGER_DIR"]) / str(tenant)
        public = Path(os.environ["EG_ENTERPRISE_VERIFY_KEY"]).read_bytes()
        with pytest.raises(ValueError, match="unresolved_erasure_intent"):
            read_tombstones(folder, public, tenant, journal)
        assert reconcile_live(factory, actor)["aborted"] == 1
        assert read_tombstones(folder, public, tenant, journal) == ()
        assert steward.post(P + f"/erasure/{request}/complete").status_code == 409
        marker = folder / (str(request) + ".json")
        marker.unlink()
        with pytest.raises(ValueError, match="incomplete_erasure_journal"):
            read_tombstones(folder, public, tenant, journal)
        checkpoint = Path(os.environ["EG_PRIVACY_CHECKPOINT_DIR"]) / (str(tenant) + ".json")
        checkpoint.unlink()
        with pytest.raises(ValueError, match="trusted_journal_checkpoint_required"):
            generate_keys()


def test_access_scope_expiry_and_stale_review(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, _factory = enterprise
    with client(engine) as planner, client(engine, "approver") as approver:
        cases = planner.get("/v1/inventory/cases").json()["items"]
        case = cases[0]
        other = cases[1]
        actor = planner.get("/v1/inventory/me").json()["actor_id"]
        request = planner.post(
            P + "/access/requests",
            json={
                "case_id": case["id"],
                "source_id": "supplier-record",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "reason": "supplier_review",
                "request_id": str(uuid4()),
            },
        ).json()["id"]
        before = approver.get(P + f"/access/{actor}/snapshot").json()["sha256"]
        assert (
            approver.post(
                P + f"/access/{request}/decision", json={"decision": "approved"}
            ).status_code
            == 200
        )
        assert (
            approver.post(
                P + "/access/reviews",
                json={"subject_id": actor, "snapshot_sha256": before, "decision": "revoke"},
            ).status_code
            == 409
        )
        for item, expected in ((case, 200), (other, 403)):
            response = planner.get(
                f"/v1/inventory/cases/{item['id']}/evidence/supplier-record",
                params={"revision": item["revision"], "sha256": item["revision_sha256"]},
            )
            assert response.status_code == expected, response.text
        with engine.begin() as connection:
            # Expiry is advanced by the fixture, without weakening the runtime boundary.
            connection.execute(text("ALTER TABLE enterprise.access_requests DISABLE TRIGGER USER"))
            connection.execute(
                text(
                    """
                    UPDATE enterprise.access_requests SET expires_at=clock_timestamp()-interval
                    '1 second' WHERE id=:id
                    """
                ),
                {"id": UUID(request)},
            )
            connection.execute(text("ALTER TABLE enterprise.access_requests ENABLE TRIGGER USER"))
        assert (
            planner.get(
                f"/v1/inventory/cases/{case['id']}/evidence/supplier-record",
                params={"revision": case["revision"], "sha256": case["revision_sha256"]},
            ).status_code
            == 403
        )


def test_nonowner_runtime_privileges_cover_enterprise_paths(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    from sqlalchemy.exc import DBAPIError

    from evidenceguard_domain.context import ActorContext, Role
    from evidenceguard_domain.enterprise import AccessRequest
    from evidenceguard_persistence.accounts import demo_tenant_id
    from evidenceguard_persistence.db import transaction

    engine, factory = enterprise
    for script in ("infra/inventory/runtime-grants.sql", "infra/enterprise/runtime-grants.sql"):
        with engine.begin() as connection:
            connection.exec_driver_sql((Path(__file__).resolve().parents[1] / script).read_text())
    tenant = demo_tenant_id(inv.DEMO_SLUG)
    planner = ActorContext(
        tenant_id=tenant, actor_id=inv.PERSONAS["planner"][0], role=Role.REVIEWER
    )
    approver = ActorContext(
        tenant_id=tenant, actor_id=inv.PERSONAS["approver"][0], role=Role.APPROVER
    )
    with transaction(factory) as session:
        session.execute(text("SET LOCAL ROLE evidenceguard_inventory_runtime"))
        assert (
            session.execute(text("SELECT current_user")).scalar_one()
            == "evidenceguard_inventory_runtime"
        )
        case = inv.list_cases(session, planner)[0]
        request = ent.request_access(
            session,
            planner,
            AccessRequest(
                case_id=case["id"],
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                reason="supplier_review",
                request_id=uuid4(),
            ),
        )
        ent.decide_access(session, approver, request, "approved")
        extra = ent.temporary_sources(session, planner, case["id"])
        assert extra == ("supplier-record",)
        result = inv.evidence(
            session,
            planner,
            UUID(case["id"]),
            "supplier-record",
            revision_no=case["revision"],
            sha256=case["revision_sha256"],
            additional_sources=extra,
        )
        assert result["classification"] == "restricted"
        ent.export_gate(session, planner, UUID(case["id"]))
        ent.revoke_principal(session, approver, planner.actor_id)
    with pytest.raises(DBAPIError) as denied, transaction(factory) as session:
        session.execute(text("SET LOCAL ROLE evidenceguard_inventory_runtime"))
        session.execute(
            text(
                """
                INSERT INTO enterprise.recovery_runs(tenant_id,id,kind,passed,
                manifest_sha256,receipt) VALUES(:t,:id,'fake', true,:sha,'{}')
                """
            ),
            {"t": tenant, "id": uuid4(), "sha": "0" * 64},
        )
    assert getattr(denied.value.orig, "sqlstate", None) == "42501"


def test_ai_authority_is_rechecked_at_publication_fence(
    enterprise: tuple[Engine, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from evidenceguard_agents import providers

    engine, factory = enterprise
    with (
        client(engine, "steward") as steward,
        client(engine, "approver") as approver,
        client(engine) as planner,
    ):
        assert (
            steward.post(P + "/releases", json={"profile": "strict-template-v2"}).status_code == 202
        )
        drain(factory, 1)
        release = steward.get(P + "/releases").json()["items"][0]
        assert (
            approver.post(
                P + f"/releases/{release['id']}/approve",
                json={
                    "config_sha256": release["config_sha256"],
                    "report_sha256": release["report_sha256"],
                },
            ).status_code
            == 200
        )
        before = planner.get("/v1/inventory/cases").json()["items"]
        case = before[0]
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/delay",
                json={
                    "expected_generation": case["generation"],
                    "lead_days": 14,
                    "request_id": str(uuid4()),
                },
            ).status_code
            == 202
        )
        original = providers.inventory_explanation
        changed = []

        def revoked_during_dispatch(*args: Any, **kwargs: Any) -> Any:
            result = original(*args, **kwargs)
            with engine.begin() as connection:
                connection.execute(
                    text("UPDATE inventory.grants SET enabled=false WHERE actor_id=:id"),
                    {"id": inv.PERSONAS["approver"][0]},
                )
            changed.append(True)
            return result

        monkeypatch.setattr(providers, "inventory_explanation", revoked_during_dispatch)
        drain(factory, 1)
        assert changed
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT count(*) FROM inventory.revisions")
            ).scalar_one() == len(before)
        # The old evaluated configuration cannot publish on a revoked approval authority.


def test_group_mapping_scope_and_reactivation_do_not_revive_old_grants(
    enterprise: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, _factory = enterprise
    with client(engine) as planner, client(engine, "approver") as approver:
        actor = planner.get("/v1/inventory/me").json()["actor_id"]
        data = approver.get(P + "/access").json()
        group = data["groups"][0]
        granted = approver.post(
            P + f"/groups/{group['id']}/membership",
            json={
                "subject_id": actor,
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "revoked": False,
            },
        )
        assert granted.status_code == 200, granted.text
        cases = planner.get("/v1/inventory/cases").json()["items"]
        case = next(c for c in cases if c["id"] == group["case_id"])
        path = f"/v1/inventory/cases/{case['id']}/evidence/supplier-record"
        params = {"revision": case["revision"], "sha256": case["revision_sha256"]}
        assert planner.get(path, params=params).status_code == 200
        assert approver.post(P + f"/principals/{actor}/revoke").status_code == 200
        assert planner.get("/v1/inventory/cases").status_code in (401, 403)
        assert approver.post(P + f"/principals/{actor}/restore").status_code == 200
        assert planner.get("/v1/inventory/cases").status_code == 401
        assert planner.post("/v1/inventory/session", json={"persona": "planner"}).status_code == 200
        assert planner.get(path, params=params).status_code == 403


def test_full_database_restore_replays_every_enterprise_tenant(
    enterprise: tuple[Engine, sessionmaker[Session]],
    test_database_url: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    from sqlalchemy import create_engine

    from evidenceguard_domain.context import ActorContext, Role
    from evidenceguard_observability.privacy_ledger import initialize, update
    from evidenceguard_persistence.db import transaction
    from evidenceguard_worker.enterprise_ops import backup, restore

    engine, factory = enterprise
    if not os.environ.get("EG_POSTGRES_BIN"):
        local = Path(__file__).resolve().parents[1] / ".local/pgroot/usr/lib/postgresql/17/bin"
        if local.exists():
            monkeypatch.setenv("EG_POSTGRES_BIN", str(local))
    tenant = uuid4()
    subject = uuid4()
    actor_id = uuid4()
    journal = uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO public.tenants(id,slug,name)
                VALUES(:id,:slug,'Synthetic second workspace')
                """
            ),
            {"id": tenant, "slug": "enterprise-" + tenant.hex[:8]},
        )
        connection.execute(
            text("INSERT INTO public.users(id,tenant_id,role) VALUES(:id,:t,'reviewer')"),
            {"id": actor_id, "t": tenant},
        )
        connection.execute(
            text(
                """
                INSERT INTO inventory.grants(tenant_id,actor_id,duties)
                VALUES(:t,:a,ARRAY['steward'])
                """
            ),
            {"t": tenant, "a": actor_id},
        )
        connection.execute(
            text("INSERT INTO enterprise.state(tenant_id,journal_id) VALUES(:t,:j)"),
            {"t": tenant, "j": journal},
        )
        connection.execute(
            text("INSERT INTO enterprise.principals(tenant_id,actor_id) VALUES(:t,:a)"),
            {"t": tenant, "a": actor_id},
        )
        connection.execute(
            text(
                """
                INSERT INTO enterprise.subjects(tenant_id,id,retention_until)
                VALUES(:t,:s,clock_timestamp())
                """
            ),
            {"t": tenant, "s": subject},
        )
        connection.execute(
            text(
                """
                INSERT INTO enterprise.personal_objects(tenant_id,id,subject_id,kind,content)
                VALUES(:t,:id,:s,'document','Synthetic second-tenant contact')
                """
            ),
            {"t": tenant, "id": uuid4(), "s": subject},
        )
    private = Path(os.environ["EG_ENTERPRISE_SIGNING_KEY"]).read_bytes()
    public = Path(os.environ["EG_ENTERPRISE_VERIFY_KEY"]).read_bytes()
    initialize(tenant, journal, private, first_key=True)
    owner = ActorContext(tenant_id=tenant, actor_id=actor_id, role=Role.REVIEWER)
    key = Path(os.environ["EG_ENTERPRISE_BACKUP_KEY"]).read_bytes()
    path = tmp_path / "multitenant.pgbackup"
    backup(factory, test_database_url, tenant, path, key)
    with transaction(factory) as session:
        request = ent.request_erasure(session, owner, subject)
    with transaction(factory) as session:
        ent.erase(session, owner, request, lambda t, s, r: update(t, s, r, journal, "prepared"))
    with transaction(factory) as session:
        ent.lock(session, owner, "steward")
        update(tenant, subject, request, journal, "committed")
    target_name = "eg_" + uuid4().hex[:10] + "_restore_test"
    admin = create_engine(test_database_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.exec_driver_sql('CREATE DATABASE "' + target_name + '"')
    try:
        target = test_database_url.set(database=target_name)
        ledger = Path(os.environ["EG_PRIVACY_LEDGER_DIR"]) / str(tenant)
        receipt = restore(path, key, target, test_database_url, tenant, public, ledger)
        assert receipt["passed"] and receipt["verified_enterprise_tenants"] == 2
        restored = create_engine(target)
        with restored.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT count(*) FROM enterprise.personal_objects WHERE tenant_id=:t"),
                    {"t": tenant},
                ).scalar_one()
                == 0
            )
        restored.dispose()
    finally:
        with admin.connect() as connection:
            connection.exec_driver_sql('DROP DATABASE "' + target_name + '" WITH (FORCE)')
        admin.dispose()


def test_real_worker_process_crash_then_lease_recovery_is_single_publish(
    enterprise: tuple[Engine, sessionmaker[Session]],
    test_database_url: Any,
    tmp_path: Path,
) -> None:
    import os
    import subprocess
    import sys
    import time

    engine, factory = enterprise
    with client(engine) as planner:
        case = planner.get("/v1/inventory/cases").json()["items"][0]
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/delay",
                json={
                    "expected_generation": case["generation"],
                    "lead_days": 14,
                    "request_id": str(uuid4()),
                },
            ).status_code
            == 202
        )
    marker = tmp_path / "claimed.txt"
    script = tmp_path / "crash_worker.py"
    script.write_text("""import os,time
from pathlib import Path
from evidenceguard_persistence.db import create_db_engine,create_session_factory
from evidenceguard_persistence.settings import load_database_settings
from evidenceguard_worker.runtime import DatabaseJobStore,run_worker
from evidenceguard_worker.registry import HandlerRegistry
factory=create_session_factory(create_db_engine(load_database_settings()))
def paused(ctx):
 Path(os.environ['EG_CRASH_MARKER']).write_text(str(ctx.job.id))
 while True: time.sleep(.05)
run_worker(DatabaseJobStore(factory),HandlerRegistry([('inventory_recompute',paused)]),once=True)
""")
    env = dict(os.environ)
    env["EG_DATABASE_URL"] = test_database_url.render_as_string(hide_password=False)
    env["EG_CRASH_MARKER"] = str(marker)
    process = subprocess.Popen(
        [sys.executable, str(script)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        deadline = time.monotonic() + 10
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists(), "worker did not claim the durable job"
        job = UUID(marker.read_text())
        process.kill()
        process.wait(timeout=10)
        with engine.begin() as connection:
            assert (
                connection.execute(
                    text("SELECT status FROM public.jobs WHERE id=:id"), {"id": job}
                ).scalar_one()
                == "running"
            )
            # Advance lease expiry in this disposable fixture, rather than waiting a minute.
            connection.execute(
                text(
                    """
                    UPDATE public.jobs SET lease_expires_at=clock_timestamp()-interval
                    '1 second' WHERE id=:id
                    """
                ),
                {"id": job},
            )
        drain(factory, 3)
        with engine.connect() as connection:
            state = (
                connection.execute(
                    text("SELECT status,attempt FROM public.jobs WHERE id=:id"), {"id": job}
                )
                .mappings()
                .one()
            )
            assert state["status"] == "succeeded" and state["attempt"] == 2
            duplicate = connection.execute(
                text(
                    """
                    SELECT case_id,generation,count(*) FROM inventory.revisions GROUP BY
                    case_id,generation HAVING count(*)>1
                    """
                )
            ).all()
            assert duplicate == []
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def test_publication_revocation_race_uses_one_lock_order(
    enterprise: tuple[Engine, sessionmaker[Session]], monkeypatch: pytest.MonkeyPatch
) -> None:
    import time
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from evidenceguard_agents import providers
    from evidenceguard_domain.context import ActorContext, Role
    from evidenceguard_persistence.accounts import demo_tenant_id
    from evidenceguard_persistence.db import transaction

    engine, factory = enterprise
    tenant = demo_tenant_id(inv.DEMO_SLUG)
    approver = ActorContext(
        tenant_id=tenant, actor_id=inv.PERSONAS["approver"][0], role=Role.APPROVER
    )
    entered, release = Event(), Event()
    original = providers.inventory_explanation

    def pause_provider(*args: Any, **kwargs: Any) -> Any:
        result = original(*args, **kwargs)
        entered.set()
        assert release.wait(5)
        return result

    monkeypatch.setattr(providers, "inventory_explanation", pause_provider)
    with client(engine) as planner:
        case = planner.get("/v1/inventory/cases").json()["items"][0]
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/delay",
                json={
                    "expected_generation": case["generation"],
                    "lead_days": 14,
                    "request_id": str(uuid4()),
                },
            ).status_code
            == 202
        )
    with ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(drain, factory, 1)
        try:
            assert entered.wait(5)
            with transaction(factory) as session:
                session.execute(text("SET LOCAL lock_timeout='750ms'"))
                ent.lock(session, approver, "approver")
                release.set()
                deadline = time.monotonic() + 5
                waiting = False
                while time.monotonic() < deadline:
                    with engine.connect() as monitor:
                        waiting = bool(
                            monitor.execute(
                                text(
                                    "SELECT count(*) FROM pg_stat_activity "
                                    "WHERE datname=current_database() "
                                    "AND wait_event_type='Lock' AND query LIKE '%enterprise.state%'"
                                )
                            ).scalar_one()
                        )
                    if waiting:
                        break
                    time.sleep(0.01)
                assert waiting, "Publication did not reach the coordinator lock"
                # This succeeds while publication waits for state. Reversed lock ordering
                # would hold the planner grant and make this fail with lock_timeout.
                ent.revoke_principal(session, approver, inv.PERSONAS["planner"][0])
        finally:
            release.set()
        worker.result(timeout=10)
    with engine.connect() as connection:
        assert (
            connection.execute(
                text("SELECT count(*) FROM inventory.revisions WHERE case_id=:id"),
                {"id": UUID(case["id"])},
            ).scalar_one()
            == 1
        )
