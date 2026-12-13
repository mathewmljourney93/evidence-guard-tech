"""Inventory job handler: frozen inputs, injected explanation and fenced publication."""

from collections.abc import Callable, Mapping
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import AdvisoryDraft, InventoryGrant, Recommendation
from evidenceguard_domain.inventory_workspace import (
    InventoryAnalyticalHandoff,
    InventoryInput,
    compute_recommendation,
)
from evidenceguard_persistence.db import transaction
from evidenceguard_persistence.inventory import current_grant, load_import, publish_revision
from evidenceguard_worker.context import JobContext
from evidenceguard_worker.inventory_cloud import GraphReceipt
from evidenceguard_worker.registry import JobHandler

Explain = Callable[[ActorContext, InventoryGrant, Recommendation], Mapping[str, Any]]


def make_handler(
    factory: sessionmaker[Session],
    explain: Explain,
    graph_impact: Callable[[UUID, str], GraphReceipt] | None = None,
) -> JobHandler:
    def handle(ctx: JobContext) -> None:
        ctx.check()
        payload = ctx.job.payload.as_dict()
        if set(payload) != {"import_id"}:
            raise ValueError("invalid_inventory_job")
        import_id = UUID(payload["import_id"])
        with transaction(factory) as session:
            imported = load_import(session, ctx.job.tenant_id, import_id)
            if imported["job_id"] != ctx.job.id:
                raise ValueError("invalid_inventory_job_binding")
            inputs = InventoryInput.model_validate_json(imported["input_payload"])
            stored_role = session.execute(
                text("SELECT role FROM public.users WHERE tenant_id=:t AND id=:id"),
                {"t": ctx.job.tenant_id, "id": imported["author_id"]},
            ).scalar_one()
            actor = ActorContext(
                tenant_id=ctx.job.tenant_id, actor_id=imported["author_id"], role=Role(stored_role)
            )
            grant = current_grant(session, actor)
        ctx.check()
        rec, quality = compute_recommendation(
            ctx.job.tenant_id, inputs, imported["generation"], str(ctx.job.id)
        )
        if imported["handoff_payload"] is not None:
            accepted = InventoryAnalyticalHandoff.model_validate_json(imported["handoff_payload"])
            rec = accepted.recommendation
            quality = accepted.quality.model_dump(mode="json")
            quality["analytical_source"] = "fabric-handoff"
        if graph_impact is not None:
            scope = graph_impact(ctx.job.tenant_id, inputs.supplier_id)
            paths = tuple(p for p in scope.paths if p.sku == rec.sku and p.site == rec.site)
            if not paths:
                raise ValueError("missing_dependency_path")
            source_ids = {edge for p in paths for edge in p.edge_source_ids}
            references = {r.source_id: r for r in rec.sources}
            for ref in scope.sources:
                if ref.source_id in source_ids:
                    references[ref.source_id] = ref
            rec = rec.model_copy(
                update={
                    "graph_paths": paths,
                    "graph_run_id": "cosmos-" + scope.request_id,
                    "sources": tuple(references.values()),
                }
            )
            quality["graph_request_id"] = scope.request_id
            quality["graph_request_charge"] = scope.request_charge
            quality["affected_scope"] = [{"sku": p.sku, "site": p.site} for p in scope.paths]
        # Authorisation is refreshed at the model-dispatch boundary, after computation.
        with transaction(factory) as session:
            grant = current_grant(session, actor)
        ctx.check()
        advisory = explain(actor, grant, rec)
        ctx.check()
        with ctx.fenced(finish=True) as fence:
            # Enterprise coordinator precedes grant locks, matching principal revocation.
            if advisory.get("enterprise_authority") is not None:
                from evidenceguard_persistence.enterprise import check_release_authority

                check_release_authority(fence.session, actor, advisory["enterprise_authority"])
                quality["enterprise_release"] = advisory["enterprise_authority"]
            current_grant(fence.session, actor, lock=True)
            publish_revision(
                fence.session,
                tenant_id=ctx.job.tenant_id,
                import_id=import_id,
                recommendation=rec,
                quality=quality,
                advisory=advisory,
            )

    return handle


def compose_inventory_handler(
    factory: sessionmaker[Session], explanation: Callable[..., AdvisoryDraft]
) -> JobHandler:
    """Inventory composition uses the shared agents boundary; local provider costs nothing."""
    import os

    from evidenceguard_domain.inventory import InventoryConflictError
    from evidenceguard_worker.inventory_cloud import (
        AzureInventoryTransport,
        CosmosGremlinAdapter,
        cosmos_client,
    )
    from evidenceguard_worker.inventory_handler import make_handler

    transport = None
    if os.environ.get("EG_INVENTORY_EXPLANATION_PROVIDER", "deterministic") == "azure-openai":
        transport = AzureInventoryTransport(
            os.environ["EG_AZURE_OPENAI_RESOURCE"],
            os.environ["EG_AZURE_OPENAI_DEPLOYMENT"],
            free_gate=lambda: os.environ.get("EG_INVENTORY_FREE_CLOUD") == "1",
        )

    def explain(
        actor: "ActorContext", grant: "InventoryGrant", rec: "Recommendation"
    ) -> dict[str, Any]:
        profile = "strict-template-v1"
        authority = None
        if os.environ.get("EG_ENTERPRISE") == "1":
            from evidenceguard_persistence.enterprise import release_authority

            if transport is not None:
                raise InventoryConflictError()
            with transaction(factory) as session:
                authority = release_authority(session, actor)
                profile = authority["profile"]
        return {
            "draft": explanation(actor, grant, rec, transport, profile=profile).model_dump(
                mode="json"
            ),
            **({"enterprise_authority": authority} if authority is not None else {}),
            "provider": "azure-openai" if transport is not None else "deterministic",
            "model": transport.deployment
            if transport is not None
            else profile
            if os.environ.get("EG_ENTERPRISE") == "1"
            else "numeric-template-v1",
        }

    graph = None
    if os.environ.get("EG_INVENTORY_GRAPH_PROVIDER", "local") == "cosmos":

        def graph(tenant_id: UUID, supplier: str) -> GraphReceipt:
            if os.environ.get("EG_INVENTORY_FREE_CLOUD") != "1":
                raise InventoryConflictError()
            client = cosmos_client(
                os.environ["EG_COSMOS_ACCOUNT"],
                os.environ["EG_COSMOS_DATABASE"],
                os.environ["EG_COSMOS_GRAPH"],
                os.environ["EG_COSMOS_READ_KEY"],
            )
            try:
                return CosmosGremlinAdapter(client, tenant_id, free_gate=lambda: True).impact(
                    supplier
                )
            finally:
                client.close()

    return make_handler(factory, explain, graph)
