"""Connected PostgreSQL/API/worker invariants for the synthetic inventory workspace."""

import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from evidenceguard_api.database import AppDatabase
from evidenceguard_api.inventory_app import create_inventory_app
from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import InventoryConflictError, SourceRef, digest
from evidenceguard_domain.inventory_workspace import (
    InventoryAnalyticalHandoff,
    InventoryForecastQuality,
    InventoryInput,
    compute_recommendation,
    prediction_digest,
    synthetic_inputs,
)
from evidenceguard_persistence import inventory as store
from evidenceguard_persistence.accounts import demo_tenant_id
from evidenceguard_persistence.db import create_session_factory, transaction
from evidenceguard_persistence.migration_config import alembic_config
from evidenceguard_worker.registry import HandlerRegistry
from evidenceguard_worker.review_wiring import build_inventory_handler
from evidenceguard_worker.runtime import DatabaseJobStore, run_worker

pytestmark = pytest.mark.integration


@pytest.fixture
def workspace(
    empty_database: Engine, test_database_url: Any
) -> Iterator[tuple[Engine, sessionmaker[Session]]]:
    with empty_database.begin() as connection:
        connection.execute(text("DROP SCHEMA IF EXISTS inventory CASCADE"))
    command.upgrade(alembic_config(database_url=test_database_url), "head")
    factory = create_session_factory(empty_database)
    store.migrate_inventory(factory)
    store.seed_workspace(factory)
    drain(factory)
    try:
        yield empty_database, factory
    finally:
        with empty_database.begin() as connection:
            connection.execute(text("DROP SCHEMA IF EXISTS inventory CASCADE"))


def drain(factory: sessionmaker[Session], count: int = 12) -> None:
    registry = HandlerRegistry([(store.KIND, build_inventory_handler(factory))])
    for _ in range(count):
        run_worker(DatabaseJobStore(factory), registry, once=True)


def client_for(engine: Engine, persona: str = "planner") -> TestClient:
    app = create_inventory_app(database=AppDatabase(engine_factory=lambda: engine), demo=True)
    client = TestClient(app, headers={"X-Inventory-Action": "1"})
    assert client.post("/v1/inventory/session", json={"persona": persona}).status_code == 200
    return client


def primary(client: TestClient) -> dict[str, Any]:
    response = client.get("/v1/inventory/cases")
    assert response.status_code == 200
    case = next(c for c in response.json()["items"] if c["sku"] == "SKU-A")
    return cast(dict[str, Any], client.get("/v1/inventory/cases/" + case["id"]).json())


def approval_body(case: dict[str, Any]) -> dict[str, Any]:
    return {"revision": case["revision"], "sha256": case["revision_sha256"], "decision": "approved"}


def release_body(case: dict[str, Any]) -> dict[str, Any]:
    return {"revision": case["revision"], "sha256": case["revision_sha256"]}


def test_full_loop_persists_across_app_restarts(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner, client_for(engine, "approver") as approver:
        before = primary(planner)
        assert before["quantity"] == 55 and before["quality"]["quarantined"] == 1
        assert before["supplier"] is None and "Northstar" not in json.dumps(before)
        assert "SUP-A" not in json.dumps(before)
        assert (
            planner.post(
                f"/v1/inventory/cases/{before['id']}/decision", json=approval_body(before)
            ).status_code
            == 403
        )
        assert (
            approver.post(
                f"/v1/inventory/cases/{before['id']}/decision", json=approval_body(before)
            ).status_code
            == 200
        )
        with client_for(engine) as restarted:
            assert primary(restarted)["status"] == "approved"
            released = restarted.post(
                f"/v1/inventory/cases/{before['id']}/export", json=release_body(before)
            )
            assert released.status_code == 200
            assert released.json()["quantity"] == 55
            assert (
                b"Northstar" not in released.content and b"supplier-record" not in released.content
            )
        change = {
            "expected_generation": before["generation"],
            "lead_days": 14,
            "request_id": str(uuid4()),
        }
        assert (
            planner.post(f"/v1/inventory/cases/{before['id']}/delay", json=change).status_code
            == 202
        )
        assert (
            planner.post(
                f"/v1/inventory/cases/{before['id']}/export", json=release_body(before)
            ).status_code
            == 409
        )
        drain(factory, 3)
        after = primary(planner)
        assert after["quantity"] == 125 and after["revision"] == 2 and after["approval"] is None
        assert (
            approver.post(
                f"/v1/inventory/cases/{after['id']}/decision", json=approval_body(before)
            ).status_code
            == 409
        )
        assert (
            approver.post(
                f"/v1/inventory/cases/{after['id']}/decision", json=approval_body(after)
            ).status_code
            == 200
        )
        released = planner.post(
            f"/v1/inventory/cases/{after['id']}/export", json=release_body(after)
        )
        assert released.status_code == 200 and released.json()["quantity"] == 125
        old = planner.get(f"/v1/inventory/cases/{after['id']}?revision=1").json()
        assert old["quantity"] == 55 and old["approval"]["decision"] == "approved"
        assert old["can_export"] is False and old["can_approve"] is False
        with transaction(factory) as session:
            count = session.execute(
                text("SELECT count(*) FROM inventory.audit WHERE event='exported'")
            ).scalar_one()
            assert count == 2


def test_evidence_access_revocation_and_safe_audit(
    workspace: tuple[Engine, sessionmaker[Session]], caplog: pytest.LogCaptureFixture
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner, client_for(engine, "steward") as steward:
        case = primary(planner)
        url = (
            f"/v1/inventory/cases/{case['id']}/evidence/supplier-record"
            f"?revision={case['revision']}&sha256={case['revision_sha256']}"
        )
        denied = planner.get(url)
        assert denied.status_code == 403 and b"Northstar" not in denied.content
        allowed = steward.get(url)
        assert allowed.status_code == 200 and allowed.json()["supplier"] == "Northstar Textiles"
        with transaction(factory) as session:
            session.execute(
                text("UPDATE inventory.grants SET restricted_sources='{}' WHERE actor_id=:id"),
                {"id": store.PERSONAS["steward"][0]},
            )
        assert steward.get(url).status_code == 403
        detail = primary(steward)
        assert detail["supplier"] is None and "Northstar" not in json.dumps(detail)
        events = planner.get("/v1/inventory/audit").json()["items"]
        assert any(e["event"] == "access_denied" for e in events)
        assert "Northstar" not in json.dumps(events) and "Northstar" not in caplog.text


def test_repeated_source_request_and_worker_do_not_duplicate_revisions(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner:
        case = primary(planner)
        payload = {
            "expected_generation": case["generation"],
            "lead_days": 14,
            "request_id": str(uuid4()),
        }
        url = f"/v1/inventory/cases/{case['id']}/delay"
        first = planner.post(url, json=payload)
        assert first.status_code == 202
        assert planner.post(url, json=payload).json() == first.json()
        drain(factory, 3)
        assert planner.post(url, json=payload).json() == first.json()
        assert planner.post(url, json=dict(payload, lead_days=20)).status_code == 409
        drain(factory, 3)
        assert len(primary(planner)["revisions"]) == 2


def test_author_and_current_approver_permissions_are_enforced(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner, client_for(engine, "approver") as approver:
        case = primary(planner)
        # Upgrade the author's current account to approver without changing revision authorship.
        with transaction(factory) as session:
            session.execute(
                text("UPDATE public.users SET role='approver' WHERE id=:id"),
                {"id": store.PERSONAS["planner"][0]},
            )
            session.execute(
                text("UPDATE inventory.grants SET duties=ARRAY['approver'] WHERE actor_id=:id"),
                {"id": store.PERSONAS["planner"][0]},
            )
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/decision", json=approval_body(case)
            ).status_code
            == 409
        )
        assert (
            approver.post(
                f"/v1/inventory/cases/{case['id']}/decision", json=approval_body(case)
            ).status_code
            == 200
        )
        with transaction(factory) as session:
            session.execute(
                text("UPDATE inventory.grants SET enabled=false WHERE actor_id=:id"),
                {"id": store.PERSONAS["approver"][0]},
            )
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/export", json=release_body(case)
            ).status_code
            == 403
        )


def test_expired_authority_and_foreign_case_fail_closed(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner, client_for(engine, "approver") as approver:
        case = primary(planner)
        assert (
            approver.post(
                f"/v1/inventory/cases/{case['id']}/decision", json=approval_body(case)
            ).status_code
            == 200
        )
        with transaction(factory) as session:
            session.execute(
                text(
                    "UPDATE inventory.cases "
                    "SET fresh_until=clock_timestamp()-interval '1 second' WHERE id=:id"
                ),
                {"id": UUID(case["id"])},
            )
        assert (
            planner.post(
                f"/v1/inventory/cases/{case['id']}/export", json=release_body(case)
            ).status_code
            == 409
        )
        for candidate in (uuid4(), demo_tenant_id("marisol-clinics")):
            assert planner.get(f"/v1/inventory/cases/{candidate}").status_code == 403


def test_cookie_csrf_identity_mode_and_public_vendor_contract(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, _factory = workspace
    with client_for(engine) as planner:
        case = primary(planner)
        planner.headers.pop("x-inventory-action")
        assert (
            planner.post("/v1/inventory/session", json={"persona": "approver"}).status_code == 403
        )
        planner.headers["x-inventory-action"] = "1"
        assert (
            planner.post(
                "/v1/inventory/session",
                json={"persona": "approver"},
                headers={"origin": "https://foreign.invalid"},
            ).status_code
            == 403
        )
        assert (
            planner.get("/v1/inventory/cases", headers={"host": "foreign.invalid"}).status_code
            == 400
        )
        assert (
            planner.get("/v1/vendors").status_code == 401
        )  # inventory cookies never authenticate vendor risk
        assert planner.get("/inventory").status_code == 200
        assert "script-src 'self'" in planner.get("/inventory").headers["content-security-policy"]
        assert case["id"]
    secure_app = create_inventory_app(database=AppDatabase(engine_factory=lambda: engine))
    with TestClient(secure_app) as secure:
        assert secure.post("/v1/inventory/session", json={"persona": "planner"}).status_code == 404


def test_history_cannot_be_changed_and_migrations_replay(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    store.migrate_inventory(factory)
    for table in ("imports", "revisions", "approvals", "audit", "source_reservations"):
        with pytest.raises(DBAPIError), engine.begin() as connection:
            connection.execute(text(f"DELETE FROM inventory.{table}"))
    with engine.connect() as connection:
        assert (
            connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0009"
        )
        assert (
            connection.execute(
                text("SELECT max(version) FROM inventory.schema_version")
            ).scalar_one()
            == 3
        )


def test_source_registration_serializes_before_export(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner, client_for(engine, "approver") as approver:
        case = primary(planner)
        assert (
            approver.post(
                f"/v1/inventory/cases/{case['id']}/decision", json=approval_body(case)
            ).status_code
            == 200
        )
    actor = ActorContext(
        tenant_id=demo_tenant_id(store.DEMO_SLUG),
        actor_id=store.PERSONAS["planner"][0],
        role=Role.REVIEWER,
    )
    locked = Event()
    release = Event()

    def change() -> None:
        with transaction(factory) as session:
            store.change_lead_time(
                session,
                actor,
                UUID(case["id"]),
                lead_days=14,
                expected_generation=1,
                request_id=uuid4(),
            )
            locked.set()
            assert release.wait(10)

    def export() -> bytes:
        with transaction(factory) as session:
            return store.export_release(
                session,
                actor,
                UUID(case["id"]),
                revision_no=case["revision"],
                sha256=case["revision_sha256"],
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(change)
        assert locked.wait(10)
        second = pool.submit(export)
        release.set()
        first.result(timeout=10)
        with pytest.raises(InventoryConflictError):
            second.result(timeout=10)
    with transaction(factory) as session:
        assert (
            session.execute(
                text("SELECT count(*) FROM inventory.audit WHERE event='exported'")
            ).scalar_one()
            == 0
        )


def test_delay_bounds_fail_without_partial_supplier_changes(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner:
        case = primary(planner)
        before = planner.get("/v1/inventory/cases").json()["items"]
        url = f"/v1/inventory/cases/{case['id']}/delay"
        payload = {"lead_days": 90, "expected_generation": 1, "request_id": str(uuid4())}
        # SKU-A permits 90, but its supplier's other SKU would exceed 90.
        assert planner.post(url, json=payload).status_code == 409
        assert planner.get("/v1/inventory/cases").json()["items"] == before
        assert planner.post(url, json=dict(payload, lead_days=True)).status_code == 422
    with transaction(factory) as session:
        assert session.execute(text("SELECT count(*) FROM inventory.imports")).scalar_one() == 12


def test_evidence_remains_bound_to_requested_revision(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner, client_for(engine, "steward") as steward:
        before = primary(planner)
        url = f"/v1/inventory/cases/{before['id']}/evidence/supplier-record"
        assert steward.get(url).status_code == 422
        old_params = release_body(before)
        assert steward.get(url, params=old_params).json()["lead_days"] == 7
        assert (
            planner.post(
                f"/v1/inventory/cases/{before['id']}/delay",
                json={"lead_days": 14, "expected_generation": 1, "request_id": str(uuid4())},
            ).status_code
            == 202
        )
        drain(factory, 3)
        after = primary(planner)
        assert steward.get(url, params=release_body(after)).json()["lead_days"] == 14
        assert steward.get(url, params=old_params).json()["lead_days"] == 7
        assert (
            steward.get(url, params=dict(old_params, sha256=after["revision_sha256"])).status_code
            == 409
        )


def test_native_handoff_requires_reservation_and_native_proof(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with client_for(engine) as planner:
        case = primary(planner)
        assert planner.get("/v1/inventory/readyz").status_code == 200
    actor = ActorContext(
        tenant_id=demo_tenant_id(store.DEMO_SLUG),
        actor_id=store.PERSONAS["steward"][0],
        role=Role.REVIEWER,
    )
    inputs: InventoryInput = synthetic_inputs()[0].model_copy(update={"source_version": 2})
    rec, metrics = compute_recommendation(actor.tenant_id, inputs, 2, str(uuid4()))
    quality = InventoryForecastQuality.model_validate(
        {
            **{
                key: value
                for key, value in metrics.items()
                if key not in {"dataset_sha256", "predictions_sha256"}
            },
            "dataset_version": rec.dataset_version,
            "forecast_run_id": rec.forecast_run_id,
            "training_cutoff": rec.training_cutoff,
            "predictions_sha256": prediction_digest(rec.predictions),
        }
    )
    rec = rec.model_copy(
        update={
            "proof": "fabric",
            "sources": (
                *rec.sources,
                SourceRef(
                    source_id="model-evaluation",
                    version="1",
                    sha256=digest(quality),
                    restricted=False,
                ),
            ),
        }
    )
    handoff = InventoryAnalyticalHandoff(recommendation=rec, quality=quality)
    with pytest.raises(InventoryConflictError), transaction(factory) as session:
        store.register_source(
            session,
            actor,
            UUID(case["id"]),
            inputs=inputs,
            expected_generation=1,
            request_id=uuid4(),
            handoff=handoff,
        )
    with transaction(factory) as session:
        store.reserve_source(
            session,
            actor,
            UUID(case["id"]),
            inputs=inputs,
            expected_generation=1,
            request_id=uuid4(),
        )
    with pytest.raises(InventoryConflictError), transaction(factory) as session:
        store.register_source(
            session,
            actor,
            UUID(case["id"]),
            inputs=inputs,
            expected_generation=2,
            request_id=uuid4(),
            handoff=handoff.model_copy(
                update={
                    "recommendation": handoff.recommendation.model_copy(update={"proof": "local"})
                }
            ),
        )
    with transaction(factory) as session:
        receipt = store.register_source(
            session,
            actor,
            UUID(case["id"]),
            inputs=inputs,
            expected_generation=2,
            request_id=uuid4(),
            handoff=handoff,
        )
        assert receipt["generation"] == 2
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM inventory.schema_version WHERE version=3"))
    with client_for(engine) as planner:
        assert planner.get("/v1/inventory/readyz").status_code == 503


def test_entra_login_binds_nonce_maps_identity_and_rechecks_revocation(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    from datetime import UTC, datetime, timedelta
    from urllib.parse import parse_qs, urlparse

    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    from evidenceguard_api.inventory_identity import EntraIdentity, EntraSettings
    from evidenceguard_domain.inventory import InventoryDeniedError

    engine, factory = workspace
    oid = uuid4()
    actor_id = store.PERSONAS["planner"][0]
    with transaction(factory) as session:
        session.execute(
            text("UPDATE inventory.grants SET entra_oid=:oid WHERE actor_id=:actor"),
            {"oid": oid, "actor": actor_id},
        )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    identity = EntraIdentity(
        AppDatabase(engine_factory=lambda: engine),
        EntraSettings(
            tenant_id=uuid4(),
            client_id=uuid4(),
            api_audience="api://inventory",
            workspace_tenant_id=demo_tenant_id(store.DEMO_SLUG),
        ),
        key_resolver=lambda _token: key.public_key(),
    )

    def login(*, wrong_nonce: bool = False) -> tuple[str, str, str]:
        url, state = identity.begin_login()
        nonce = parse_qs(urlparse(url).query)["nonce"][0]
        now = datetime.now(UTC)
        claims = {
            "iss": identity.settings.issuer,
            "aud": str(identity.settings.client_id),
            "tid": str(identity.settings.tenant_id),
            "oid": str(oid),
            "ver": "2.0",
            "iat": now - timedelta(seconds=5),
            "nbf": now - timedelta(seconds=5),
            "exp": now + timedelta(minutes=5),
            "nonce": "wrong" if wrong_nonce else nonce,
        }
        token = jwt.encode(claims, key, algorithm="RS256")
        return state, token, nonce

    state, signed, _nonce = login(wrong_nonce=True)
    with pytest.raises(InventoryDeniedError):
        identity.finish_login(
            state, "fake-code", state, exchange=lambda _fields: {"id_token": signed}
        )
    state, signed, _nonce = login()
    cookie = identity.finish_login(
        state, "fake-code", state, exchange=lambda _fields: {"id_token": signed}
    )
    with pytest.raises(InventoryDeniedError):
        identity.finish_login(
            state, "fake-code", state, exchange=lambda _fields: {"id_token": signed}
        )
    with transaction(factory) as session:
        actor = store.session_actor(session, cookie, mode="entra")
        assert actor is not None and actor.actor_id == actor_id
        assert store.session_actor(session, cookie, mode="synthetic") is None
        session.execute(
            text("UPDATE inventory.grants SET enabled=false WHERE actor_id=:actor"),
            {"actor": actor_id},
        )
    with pytest.raises(InventoryDeniedError), transaction(factory) as session:
        store.session_actor(session, cookie, mode="entra")


def test_runtime_privileges_allow_locked_review_without_grant_administration(
    workspace: tuple[Engine, sessionmaker[Session]],
) -> None:
    engine, factory = workspace
    with engine.begin() as connection:
        connection.exec_driver_sql(
            (Path(__file__).resolve().parents[1] / "infra/inventory/runtime-grants.sql").read_text()
        )
    with client_for(engine) as planner:
        case = primary(planner)
    approver_id, _name, role = store.PERSONAS["approver"]
    actor = ActorContext(tenant_id=demo_tenant_id(store.DEMO_SLUG), actor_id=approver_id, role=role)
    with transaction(factory) as session:
        session.execute(text("SET LOCAL ROLE evidenceguard_inventory_runtime"))
        assert session.execute(text("SELECT current_user")).scalar_one() == (
            "evidenceguard_inventory_runtime"
        )
        assert not session.execute(
            text("SELECT has_column_privilege(current_user,'inventory.grants','duties','UPDATE')")
        ).scalar_one()
        assert not session.execute(
            text("SELECT has_column_privilege(current_user,'public.users','role','UPDATE')")
        ).scalar_one()
        store.decide(
            session,
            actor,
            UUID(case["id"]),
            revision_no=case["revision"],
            sha256=case["revision_sha256"],
            decision="approved",
            comment="Synthetic review",
        )
        released = json.loads(
            store.export_release(
                session,
                actor,
                UUID(case["id"]),
                revision_no=case["revision"],
                sha256=case["revision_sha256"],
            )
        )
        assert released["quantity"] == 55
    with pytest.raises(DBAPIError), transaction(factory) as session:
        session.execute(text("SET LOCAL ROLE evidenceguard_inventory_runtime"))
        session.execute(text("UPDATE inventory.grants SET duties=ARRAY['approver']"))

    # Principals without referencing rows prove the guard, rather than an incidental FK,
    # prevents moving a privileged grant or changing an ungranted user's identity.
    ungranted = uuid4()
    with transaction(factory) as session:
        session.execute(
            text("INSERT INTO public.users(tenant_id,id,role) VALUES(:tenant,:id,'reviewer')"),
            {"tenant": actor.tenant_id, "id": ungranted},
        )
    for statement, parameters in (
        (
            "UPDATE inventory.grants SET actor_id=:new WHERE tenant_id=:tenant AND actor_id=:old",
            {"tenant": actor.tenant_id, "new": ungranted, "old": store.PERSONAS["steward"][0]},
        ),
        (
            "UPDATE public.users SET id=:new WHERE tenant_id=:tenant AND id=:old",
            {"tenant": actor.tenant_id, "new": uuid4(), "old": ungranted},
        ),
    ):
        with pytest.raises(DBAPIError) as blocked, transaction(factory) as session:
            session.execute(text("SET LOCAL ROLE evidenceguard_inventory_runtime"))
            session.execute(text(statement), parameters)
        assert getattr(blocked.value.orig, "sqlstate", None) == "23514"
        assert "principal_identity_immutable" in str(blocked.value.orig)
