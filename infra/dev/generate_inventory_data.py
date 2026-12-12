"""Generate the entire synthetic review dataset without downloads or model calls."""

import argparse
import json
from pathlib import Path
from uuid import uuid5

from evidenceguard_domain.inventory_workspace import synthetic_inputs
from evidenceguard_persistence.accounts import demo_tenant_id
from evidenceguard_persistence.inventory import DEMO_SLUG, NAMESPACE


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path(".local/inventory-data"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    catalog = []
    vertices = {}
    edges = []
    tenant = demo_tenant_id(DEMO_SLUG)
    for data in synthetic_inputs():
        case_id = uuid5(NAMESPACE, f"{tenant}:{data.sku}:{data.site}")
        (args.output / (data.sku + ".json")).write_text(data.model_dump_json(indent=2) + "\n")
        (args.output / (data.sku + ".ndjson")).write_text(data.raw_batch().content)
        catalog.append(
            {
                "case_id": str(case_id),
                "sku": data.sku,
                "site": data.site,
                "product_name": data.product_name,
            }
        )
        nodes = [
            ("Supplier", data.supplier_id, data.supplier_name),
            ("Component", "COMP-" + data.sku, data.component_name),
            ("SKU", data.sku, data.product_name),
            ("Site", data.site, data.site_name),
        ]
        for kind, key, name in nodes:
            vertices[key] = {
                "id": key,
                "label": kind,
                "name": name,
                "tenantId": str(tenant),
                "sourceVersion": 1,
            }
        for n, relation in enumerate(("supplies", "used_by", "stocked_at")):
            source_id = data.sku + ("-supply", "-component", "-site")[n]
            edges.append(
                {
                    "id": source_id,
                    "source": nodes[n][1],
                    "target": nodes[n + 1][1],
                    "label": relation,
                    "sourceId": source_id,
                    "tenantId": str(tenant),
                    "sourceVersion": 1,
                }
            )
    (args.output / "catalog.json").write_text(
        json.dumps({"tenant_id": str(tenant), "cases": catalog}, indent=2) + "\n"
    )
    (args.output / "graph.json").write_text(
        json.dumps({"vertices": list(vertices.values()), "edges": edges}, indent=2) + "\n"
    )
    print(
        f"Generated {len(catalog)} synthetic inventory cases and {len(edges)} typed dependencies."
    )


if __name__ == "__main__":
    main()
