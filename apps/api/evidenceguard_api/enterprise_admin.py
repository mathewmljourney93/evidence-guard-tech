"""Operator-only keys, independent verification and external erasure tombstones.

No database connection is needed for key generation or verification. Never print private keys.
"""

import argparse
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evidenceguard_observability.audit_signing import verify_pack


def generate_keys() -> None:
    path = Path(os.environ.get("EG_ENTERPRISE_SIGNING_KEY", ".local/enterprise-signing-key.pem"))
    public = Path(os.environ.get("EG_ENTERPRISE_VERIFY_KEY", ".local/enterprise-audit.pub"))
    path.parent.mkdir(parents=True, exist_ok=True)
    public.parent.mkdir(parents=True, exist_ok=True)
    first_key = not path.exists()
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("invalid_signing_key")
    else:
        key = Ed25519PrivateKey.generate()
        data = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
    encoded = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if public.exists() and public.read_bytes() != encoded:
        raise ValueError("public_key_mismatch")
    public.write_bytes(encoded)
    backup_key = Path(os.environ.get("EG_ENTERPRISE_BACKUP_KEY", ".local/enterprise-backup.key"))
    backup_key.parent.mkdir(parents=True, exist_ok=True)
    if not backup_key.exists():
        descriptor = os.open(backup_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(os.urandom(32))
    if len(backup_key.read_bytes()) != 32:
        raise ValueError("invalid_backup_key")
    from uuid import uuid5

    from evidenceguard_observability.privacy_ledger import initialize
    from evidenceguard_persistence import inventory
    from evidenceguard_persistence.accounts import demo_tenant_id
    from evidenceguard_persistence.enterprise import NAMESPACE

    tenant = demo_tenant_id(inventory.DEMO_SLUG)
    initialize(
        tenant, uuid5(NAMESPACE, "journal:" + str(tenant)), path.read_bytes(), first_key=first_key
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Enterprise operator tools")
    parser.add_argument("command", choices=("keygen", "verify"))
    parser.add_argument("--pack", type=Path)
    parser.add_argument("--public-key", type=Path)
    args = parser.parse_args()
    if args.command == "keygen":
        generate_keys()
        print("External signing key and verification key are ready.")
    else:
        if args.pack is None or args.public_key is None:
            parser.error("--pack and --public-key required")
        if args.pack.stat().st_size > 4_194_304:
            raise ValueError("audit_package_too_large")
        result: dict[str, Any] = verify_pack(
            json.loads(args.pack.read_bytes()), args.public_key.read_bytes()
        )
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
