"""Register a source generation or import its Fabric analytical handoff through the API."""

import argparse
import json
import os
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlparse
from uuid import UUID, uuid4

from evidenceguard_domain.inventory import InventoryConflictError
from evidenceguard_domain.inventory_workspace import InventoryAnalyticalHandoff, InventoryInput
from evidenceguard_worker.inventory_cloud import FabricHandoffReader, workload_token


def main() -> None:
    parser = argparse.ArgumentParser(description="Versioned inventory producer handoff")
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--case", type=UUID, required=True)
    parser.add_argument("--expected-generation", type=int, required=True)
    parser.add_argument("--request-id", type=UUID)
    parser.add_argument("--handoff", type=Path)
    parser.add_argument("--fabric-run", type=UUID)
    parser.add_argument("--etag")
    args = parser.parse_args()
    inputs = InventoryInput.model_validate_json(args.inputs.read_bytes())
    request_id = args.request_id or uuid4()
    body = {
        "case_id": str(args.case),
        "expected_generation": args.expected_generation,
        "request_id": str(request_id),
        "inputs": inputs.model_dump(mode="json"),
    }
    handoff = None
    etag = None
    if args.handoff:
        handoff = InventoryAnalyticalHandoff.model_validate_json(args.handoff.read_bytes())
    elif args.fabric_run:
        if not args.etag:
            parser.error("--etag is required for a Fabric read")
        receipt = FabricHandoffReader(
            UUID(os.environ["EG_FABRIC_WORKSPACE_ID"]),
            UUID(os.environ["EG_FABRIC_LAKEHOUSE_ID"]),
            free_gate=lambda: os.environ.get("EG_INVENTORY_FREE_CLOUD") == "1",
        ).read(args.fabric_run, UUID(os.environ["EG_INVENTORY_TENANT_ID"]), expected_etag=args.etag)
        handoff, etag = receipt.handoff, receipt.etag
    if handoff is not None:
        body["handoff"] = handoff.model_dump(mode="json")
    endpoint = urlparse(os.environ.get("EG_INVENTORY_API_ORIGIN", "http://127.0.0.1:8000"))
    if (
        endpoint.username
        or endpoint.password
        or endpoint.path not in ("", "/")
        or endpoint.query
        or endpoint.fragment
        or endpoint.scheme not in ("http", "https")
        or (endpoint.scheme == "http" and endpoint.hostname not in ("localhost", "127.0.0.1"))
    ):
        raise ValueError("invalid_inventory_api_origin")
    token = os.environ.get("EG_INVENTORY_IMPORT_TOKEN")
    if not token:
        token = workload_token(os.environ["EG_ENTRA_API_SCOPE"])
    connection_type = HTTPSConnection if endpoint.scheme == "https" else HTTPConnection
    if endpoint.hostname is None:
        raise ValueError("invalid_inventory_api_origin")
    connection = connection_type(endpoint.hostname, endpoint.port, timeout=20)
    try:
        connection.request(
            "POST",
            "/v1/inventory/imports" if handoff is not None else "/v1/inventory/source-reservations",
            body=json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        result = response.read(1048577)
        if response.status not in (200, 202) or len(result) > 1048576:
            raise InventoryConflictError()
        receipt = json.loads(result)
        receipt["request_id"] = str(request_id)
        if etag:
            receipt["source_etag"] = etag
        print(json.dumps(receipt, sort_keys=True))
    finally:
        connection.close()


if __name__ == "__main__":
    main()
