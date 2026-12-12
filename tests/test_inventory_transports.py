"""Bounded, offline transport and authorised model-boundary checks."""

import json
from pathlib import Path
from typing import Never
from uuid import uuid4

import pytest

from evidenceguard_agents.providers import inventory_explanation
from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import (
    InventoryConflictError,
    InventoryDeniedError,
    InventoryGrant,
)
from evidenceguard_worker.inventory_cloud import (
    AzureInventoryTransport,
    CosmosGremlinAdapter,
    FabricHandoffReader,
)
from evidenceguard_worker.inventory_demo import AUTHOR, TENANT, fixture_recommendation


def test_live_adapters_require_free_gate_before_credentials_or_connections() -> None:
    def forbidden(*args: object, **kwargs: object) -> Never:
        raise AssertionError("network_dispatched")

    model = AzureInventoryTransport(
        "example-resource",
        "example-model",
        free_gate=lambda: False,
        token=forbidden,
        connection_factory=forbidden,
    )
    with pytest.raises(InventoryConflictError):
        model({})
    fabric = FabricHandoffReader(
        uuid4(), uuid4(), free_gate=lambda: False, token=forbidden, connection_factory=forbidden
    )
    with pytest.raises(InventoryConflictError):
        fabric.read(uuid4(), uuid4(), expected_etag='"v1"')
    with pytest.raises(InventoryConflictError):
        CosmosGremlinAdapter(object(), uuid4(), free_gate=lambda: False).impact("SUP-A")


def test_model_projection_never_contains_restricted_supplier_metadata() -> None:
    rec = fixture_recommendation(Path(__file__).resolve().parents[1] / "fixtures/inventory")
    actor = ActorContext(tenant_id=TENANT, actor_id=AUTHOR, role=Role.REVIEWER)
    grant = InventoryGrant(tenant_id=TENANT, actor_id=AUTHOR, duties=("planner",))
    valid = inventory_explanation(actor, grant, rec)
    requests = []

    def transport(request: dict[str, object]) -> str:
        requests.append(request)
        return valid.model_dump_json()

    inventory_explanation(actor, grant, rec, transport)
    payload = json.dumps(requests)
    assert "SUP-A" not in payload and "edge-1" not in payload and "supplier-record" not in payload
    assert "quantity" in payload
    with pytest.raises(InventoryDeniedError):
        inventory_explanation(actor, grant.model_copy(update={"duties": ()}), rec, transport)
    assert len(requests) == 1


def test_cloud_resource_names_cannot_redirect_credentials() -> None:
    for resource in (
        "https://foreign.invalid",
        "example.other",
        "example/../../secret",
        "user@host",
    ):
        with pytest.raises(ValueError):
            AzureInventoryTransport(resource, "model", free_gate=lambda: True)
