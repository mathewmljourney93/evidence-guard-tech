"""Opt-in inventory application and administration; the vendor app factory is unchanged."""

import argparse
import os
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, cast

if TYPE_CHECKING:
    from evidenceguard_api.inventory_identity import EntraIdentity
from uuid import UUID

from alembic import command
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from evidenceguard_api.app import create_app
from evidenceguard_api.auth import authenticated_actor
from evidenceguard_api.database import AppDatabase
from evidenceguard_domain.context import ActorContext
from evidenceguard_domain.inventory import (
    InventoryConflictError,
    InventoryDeniedError,
)
from evidenceguard_domain.inventory_workspace import InventoryAnalyticalHandoff, InventoryInput
from evidenceguard_persistence import inventory as store
from evidenceguard_persistence.db import create_db_engine, create_session_factory, transaction
from evidenceguard_persistence.migration_config import alembic_config
from evidenceguard_persistence.settings import DatabaseConfigurationError, load_database_settings

COOKIE = "eg_inventory_session"
STATIC = Path(__file__).parent / "inventory_ui"


class ClosedBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(ClosedBody):
    persona: str = Field(pattern="^(planner|steward|approver)$")


class Delay(ClosedBody):
    expected_generation: int = Field(strict=True, ge=1)
    lead_days: int = Field(strict=True, ge=1, le=90)
    request_id: UUID


class Decision(ClosedBody):
    revision: int = Field(ge=1)
    sha256: str = Field(pattern="^[a-f0-9]{64}$")
    decision: str = Field(pattern="^(approved|rejected)$")
    comment: str = Field(default="", max_length=1000)


class Release(ClosedBody):
    revision: int = Field(ge=1)
    sha256: str = Field(pattern="^[a-f0-9]{64}$")


class Reservation(ClosedBody):
    case_id: UUID
    expected_generation: int = Field(ge=1)
    request_id: UUID
    inputs: InventoryInput


class Handoff(ClosedBody):
    case_id: UUID
    expected_generation: int = Field(ge=1)
    request_id: UUID
    inputs: InventoryInput
    handoff: InventoryAnalyticalHandoff


def create_inventory_app(
    *,
    database: AppDatabase | None = None,
    demo: bool = False,
    enterprise: bool = False,
    entra_authenticator: "EntraIdentity | None" = None,
) -> FastAPI:
    """Compose inventory on the shared backend, with explicit synthetic-session opt-in."""
    if demo and entra_authenticator is not None:
        raise ValueError("inventory_identity_modes_are_exclusive")
    app = create_app(database=database)
    db: AppDatabase = app.state.database
    app.title = "EvidenceGuard · Governed Inventory"

    @app.middleware("http")
    async def inventory_headers(request: Request, call_next: Any) -> Response:
        if request.url.path.startswith(("/inventory", "/v1/inventory")) or request.url.path == "/":
            host = request.headers.get("host", "").split(":")[0]
            allowed = {"localhost", "127.0.0.1", "testserver"}
            allowed.update(
                v.strip() for v in os.environ.get("EG_INVENTORY_HOSTS", "").split(",") if v.strip()
            )
            if host not in allowed:
                return Response(status_code=400)
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                origin = request.headers.get("origin")
                expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
                if origin is not None and origin != expected:
                    return Response(status_code=403)
                if request.cookies.get(COOKIE) and request.headers.get("x-inventory-action") != "1":
                    return Response(status_code=403)
            response = cast(Response, await call_next(request))
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            )
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "no-store"
            return response
        return cast(Response, await call_next(request))

    @app.exception_handler(InventoryDeniedError)
    def denied(_request: Request, _error: InventoryDeniedError) -> Response:
        known_actor = getattr(_request.state, "inventory_actor", None)
        case_value = _request.path_params.get("case_id")
        if known_actor is not None and case_value is not None:
            try:
                with transaction(db.session_factory()) as session:
                    found = session.execute(
                        text("SELECT id FROM inventory.cases WHERE tenant_id=:t AND id=:id"),
                        {"t": known_actor.tenant_id, "id": UUID(str(case_value))},
                    ).first()
                    if found:
                        store._event(session, known_actor, UUID(str(case_value)), "access_denied")
            except (SQLAlchemyError, ValueError):
                pass
        return Response(
            content='{"detail":"Access to this record is not permitted."}',
            status_code=403,
            media_type="application/json",
        )

    @app.exception_handler(InventoryConflictError)
    def conflict(_request: Request, _error: InventoryConflictError) -> Response:
        return Response(
            content='{"detail":"The decision or source has changed. Refresh before continuing."}',
            status_code=409,
            media_type="application/json",
        )

    @app.exception_handler(SQLAlchemyError)
    def database_failed(_request: Request, _error: SQLAlchemyError) -> Response:
        return Response(
            content='{"detail":"The inventory service is unavailable."}',
            status_code=503,
            media_type="application/json",
        )

    def actor(request: Request) -> ActorContext:
        try:
            resolved: ActorContext | None = None
            if (demo or entra_authenticator is not None) and (token := request.cookies.get(COOKIE)):
                with transaction(db.session_factory()) as session:
                    resolved = store.session_actor(
                        session, token, "entra" if entra_authenticator else "synthetic"
                    )
                if resolved is None:
                    raise HTTPException(status_code=401)
            elif entra_authenticator is not None:
                resolved = entra_authenticator(request)
            else:
                resolved = authenticated_actor(request, None)
            if enterprise:
                from evidenceguard_persistence.enterprise import require_actor

                with transaction(db.session_factory()) as session:
                    require_actor(session, resolved)
            request.state.inventory_actor = resolved
            return resolved
        except DatabaseConfigurationError:
            raise HTTPException(status_code=503) from None

    @app.get("/inventory/auth/login", include_in_schema=False)
    def entra_login() -> RedirectResponse:
        if entra_authenticator is None:
            raise HTTPException(status_code=404)
        url, state = entra_authenticator.begin_login()
        response = RedirectResponse(url, status_code=303)
        response.set_cookie(
            "eg_inventory_oauth",
            state,
            httponly=True,
            samesite="lax",
            secure=entra_authenticator.settings.redirect_uri.startswith("https:"),
            max_age=300,
            path="/inventory/auth",
        )
        return response

    @app.get("/inventory/auth/callback", include_in_schema=False)
    def entra_callback(request: Request, state: str, code: str) -> RedirectResponse:
        if entra_authenticator is None:
            raise HTTPException(status_code=404)
        token = entra_authenticator.finish_login(
            state, code, request.cookies.get("eg_inventory_oauth", "")
        )
        response = RedirectResponse("/inventory", status_code=303)
        response.set_cookie(
            COOKIE,
            token,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            max_age=28800,
            path="/v1/inventory",
        )
        response.delete_cookie("eg_inventory_oauth", path="/inventory/auth")
        return response

    @app.get("/", include_in_schema=False)
    @app.get("/inventory", include_in_schema=False)
    def home() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/v1/inventory/readyz")
    def inventory_ready() -> Response:
        try:
            with transaction(db.session_factory()) as session:
                version = session.execute(
                    text("SELECT max(version) FROM inventory.schema_version")
                ).scalar_one()
            return Response(
                content='{"status":"ready"}' if version == 3 else '{"status":"unavailable"}',
                status_code=200 if version == 3 else 503,
                media_type="application/json",
            )
        except (SQLAlchemyError, DatabaseConfigurationError):
            return Response(
                content='{"status":"unavailable"}', status_code=503, media_type="application/json"
            )

    @app.get("/v1/inventory/config")
    def config() -> dict[str, Any]:
        return {
            "demo": demo,
            "enterprise": enterprise,
            "identity_mode": "synthetic" if demo else "entra" if entra_authenticator else "api-key",
            "workspace": "Northline Trading",
            "data": "synthetic",
            "purchasing_enabled": False,
        }

    @app.post("/v1/inventory/session")
    def login(body: Login, request: Request, response: Response) -> dict[str, Any]:
        if not demo or entra_authenticator is not None:
            raise HTTPException(status_code=404)
        with transaction(db.session_factory()) as session:
            token, resolved = store.create_demo_session(session, body.persona)
            if enterprise:
                from evidenceguard_persistence.enterprise import require_actor

                require_actor(session, resolved)
        response.set_cookie(
            COOKIE,
            token,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            max_age=28800,
            path="/v1/inventory",
        )
        return {"actor_id": str(resolved.actor_id), "persona": body.persona}

    @app.delete("/v1/inventory/session")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        import hashlib

        token = request.cookies.get(COOKIE, "")
        with transaction(db.session_factory()) as session:
            session.execute(
                text("DELETE FROM inventory.sessions WHERE secret_sha256=:sha"),
                {"sha": hashlib.sha256(token.encode()).hexdigest()},
            )
        response.delete_cookie(COOKIE, path="/v1/inventory")
        return {"signed_out": True}

    @app.get("/v1/inventory/me")
    def me(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            grant = store.current_grant(session, current)
        name = next(
            (v[1] for v in store.PERSONAS.values() if v[0] == current.actor_id), "Workspace member"
        )
        return {
            "actor_id": str(current.actor_id),
            "tenant_id": str(current.tenant_id),
            "role": current.role.value,
            "duties": grant.duties,
            "name": name,
            "restricted_sources": grant.restricted_sources,
        }

    @app.get("/v1/inventory/cases")
    def cases(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"items": store.list_cases(session, current)}

    @app.get("/v1/inventory/cases/{case_id}")
    def detail(
        case_id: UUID, current: Annotated[ActorContext, Depends(actor)], revision: int | None = None
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.case_view(session, current, case_id, revision_no=revision)

    @app.get("/v1/inventory/cases/{case_id}/impact")
    def impact(case_id: UUID, current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"items": store.supplier_scope(session, current, case_id)}

    @app.post("/v1/inventory/cases/{case_id}/delay", status_code=202)
    def delay(
        case_id: UUID, body: Delay, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        if not demo:
            raise HTTPException(status_code=404)
        with transaction(db.session_factory()) as session:
            return store.change_lead_time(
                session,
                current,
                case_id,
                lead_days=body.lead_days,
                expected_generation=body.expected_generation,
                request_id=body.request_id,
            )

    @app.post("/v1/inventory/source-reservations", status_code=202)
    def reserve(
        body: Reservation, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.reserve_source(
                session,
                current,
                body.case_id,
                inputs=body.inputs,
                expected_generation=body.expected_generation,
                request_id=body.request_id,
            )

    @app.post("/v1/inventory/imports", status_code=202)
    def import_handoff(
        body: Handoff, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return store.register_source(
                session,
                current,
                body.case_id,
                inputs=body.inputs,
                expected_generation=body.expected_generation,
                request_id=body.request_id,
                handoff=body.handoff,
            )

    @app.post("/v1/inventory/cases/{case_id}/decision")
    def decision(
        case_id: UUID, body: Decision, current: Annotated[ActorContext, Depends(actor)]
    ) -> dict[str, Any]:
        if body.decision == "rejected" and not body.comment.strip():
            raise HTTPException(status_code=422)
        with transaction(db.session_factory()) as session:
            return store.decide(
                session,
                current,
                case_id,
                revision_no=body.revision,
                sha256=body.sha256,
                decision=body.decision,
                comment=body.comment,
            )

    @app.post("/v1/inventory/cases/{case_id}/export")
    def export(
        case_id: UUID, body: Release, current: Annotated[ActorContext, Depends(actor)]
    ) -> Response:
        with transaction(db.session_factory()) as session:
            if enterprise:
                from evidenceguard_persistence.enterprise import export_gate

                export_gate(session, current, case_id)
            payload = store.export_release(
                session, current, case_id, revision_no=body.revision, sha256=body.sha256
            )
        return Response(
            content=payload,
            media_type="application/json",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="decision-{case_id}-r{body.revision}.json"'
                )
            },
        )

    @app.get("/v1/inventory/cases/{case_id}/evidence/{source_id}")
    def source(
        case_id: UUID,
        source_id: str,
        current: Annotated[ActorContext, Depends(actor)],
        revision: Annotated[int, Query(ge=1)],
        sha256: Annotated[str, Query(pattern="^[a-f0-9]{64}$")],
    ) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            additional: tuple[str, ...] = ()
            if enterprise:
                from evidenceguard_persistence.enterprise import temporary_sources

                additional = temporary_sources(session, current, case_id)
            return store.evidence(
                session,
                current,
                case_id,
                source_id,
                revision_no=revision,
                sha256=sha256,
                additional_sources=additional,
            )

    @app.get("/v1/inventory/audit")
    def audit(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"items": store.audit_rows(session, current)}

    @app.get("/v1/inventory/pipelines")
    def pipelines(current: Annotated[ActorContext, Depends(actor)]) -> dict[str, Any]:
        with transaction(db.session_factory()) as session:
            return {"items": store.pipeline_rows(session, current)}

    if enterprise:
        from evidenceguard_api.enterprise_routes import install

        install(app, db, actor)
    app.mount("/inventory/assets", StaticFiles(directory=STATIC), name="inventory-assets")
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="EvidenceGuard inventory workspace")
    parser.add_argument("command", choices=("init", "serve"))
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--entra", action="store_true")
    parser.add_argument("--enterprise", action="store_true")
    args = parser.parse_args()
    if args.command == "init":
        settings = load_database_settings()
        command.upgrade(alembic_config(database_url=settings.sqlalchemy_url()), "head")
        engine = create_db_engine(settings)
        try:
            factory = create_session_factory(engine)
            store.migrate_inventory(factory)
            store.seed_workspace(factory)
            if args.enterprise:
                from evidenceguard_persistence import enterprise as assurance

                assurance.migrate(factory)
                assurance.seed(factory)
        finally:
            engine.dispose()
        print("Inventory schema and synthetic workspace are ready.")
    else:
        import uvicorn

        database = AppDatabase()
        identity = None
        if args.entra:
            if args.demo:
                parser.error("Choose either local demo identities or Entra identity")
            from evidenceguard_api.inventory_identity import EntraIdentity, EntraSettings

            identity = EntraIdentity(
                database,
                EntraSettings(
                    tenant_id=UUID(os.environ["EG_ENTRA_TENANT_ID"]),
                    client_id=UUID(os.environ["EG_ENTRA_CLIENT_ID"]),
                    api_audience=os.environ["EG_ENTRA_API_AUDIENCE"],
                    workspace_tenant_id=UUID(os.environ["EG_ENTRA_WORKSPACE_TENANT_ID"])
                    if os.environ.get("EG_ENTRA_WORKSPACE_TENANT_ID")
                    else None,
                    redirect_uri=os.environ.get(
                        "EG_ENTRA_REDIRECT_URI", "http://localhost:8000/inventory/auth/callback"
                    ),
                ),
            )
        uvicorn.run(
            create_inventory_app(
                database=database,
                demo=args.demo,
                entra_authenticator=identity,
                enterprise=args.enterprise,
            ),
            host="127.0.0.1",
            port=args.port,
            access_log=False,
        )


if __name__ == "__main__":
    main()
