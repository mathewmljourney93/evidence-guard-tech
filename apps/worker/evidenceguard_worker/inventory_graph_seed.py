"""Idempotent setup of a synthetic Cosmos Gremlin fixture; separate from runtime reads."""

import argparse
import json
import os
from pathlib import Path

from evidenceguard_domain.inventory import InventoryConflictError
from evidenceguard_worker.inventory_cloud import cosmos_client


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("EG_INVENTORY_FREE_CLOUD") != "1":
        raise InventoryConflictError()
    fixture = json.loads(args.fixture.read_bytes())
    client = cosmos_client(
        os.environ["EG_COSMOS_ACCOUNT"],
        os.environ["EG_COSMOS_DATABASE"],
        os.environ["EG_COSMOS_GRAPH"],
        os.environ["EG_COSMOS_SETUP_KEY"],
    )
    try:
        for vertex in fixture["vertices"]:
            exists = (
                client.submit(
                    "g.V().has('tenantId',tenant).has('id',identifier).count()",
                    bindings={"tenant": vertex["tenantId"], "identifier": vertex["id"]},
                )
                .all()
                .result(timeout=20)
            )
            if not exists[0]:
                client.submit(
                    "g.addV(label).property('id',identifier).property('tenantId',tenant).property('name',name).property('sourceVersion',version)",
                    bindings={
                        "label": vertex["label"],
                        "identifier": vertex["id"],
                        "tenant": vertex["tenantId"],
                        "name": vertex["name"],
                        "version": vertex["sourceVersion"],
                    },
                ).all().result(timeout=20)
        for edge in fixture["edges"]:
            bindings = {
                "tenant": edge["tenantId"],
                "identifier": edge["id"],
                "source": edge["source"],
                "target": edge["target"],
                "label": edge["label"],
                "sourceId": edge["sourceId"],
                "version": edge["sourceVersion"],
            }
            exists = (
                client.submit(
                    "g.E().has('tenantId',tenant).has('id',identifier).count()", bindings=bindings
                )
                .all()
                .result(timeout=20)
            )
            if not exists[0]:
                client.submit(
                    "g.V().has('tenantId',tenant).has('id',source).addE(label).to(g.V().has('tenantId',tenant).has('id',target)).property('id',identifier).property('tenantId',tenant).property('sourceId',sourceId).property('sourceVersion',version)",
                    bindings=bindings,
                ).all().result(timeout=20)
        print("Synthetic graph fixture is ready.")
    finally:
        client.close()


if __name__ == "__main__":
    main()
