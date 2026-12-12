"""Data-minimised signed audit packages, verified against a separately trusted public key."""

import base64
import hashlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from evidenceguard_domain.enterprise import canonical, sha


class AuditVerificationError(ValueError):
    def __init__(self) -> None:
        super().__init__("audit_package_verification_failed")


def sign_pack(snapshot: dict[str, Any], private_pem: bytes) -> dict[str, Any]:
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise AuditVerificationError()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {
        "schema": "evidenceguard.signed-audit.v1",
        "snapshot": snapshot,
        "sha256": sha(snapshot),
        "key_fingerprint": hashlib.sha256(public).hexdigest(),
        "signature": base64.b64encode(key.sign(canonical(snapshot))).decode(),
    }


def verify_pack(pack: dict[str, Any], public_pem: bytes) -> dict[str, Any]:
    try:
        if (
            set(pack) != {"schema", "snapshot", "sha256", "key_fingerprint", "signature"}
            or pack["schema"] != "evidenceguard.signed-audit.v1"
        ):
            raise AuditVerificationError()
        key = serialization.load_pem_public_key(public_pem)
        if not isinstance(key, Ed25519PublicKey):
            raise AuditVerificationError()
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        snapshot = pack["snapshot"]
        if (
            set(snapshot)
            != {
                "schema",
                "tenant_id",
                "created_at",
                "events",
                "control_history",
                "decision_revisions",
                "approvals",
            }
            or snapshot["schema"] != "evidenceguard.audit-pack.v1"
        ):
            raise AuditVerificationError()
        if (
            sha(snapshot) != pack["sha256"]
            or hashlib.sha256(raw).hexdigest() != pack["key_fingerprint"]
        ):
            raise AuditVerificationError()
        key.verify(base64.b64decode(pack["signature"], validate=True), canonical(snapshot))
        previous = "0" * 64
        revision = None
        for event in snapshot["events"]:
            body = {k: v for k, v in event.items() if k != "sha256"}
            if (
                event["tenant_id"] != snapshot["tenant_id"]
                or event["previous_sha256"] != previous
                or sha(body) != event["sha256"]
                or (revision is not None and event["revision"] != revision + 1)
            ):
                raise AuditVerificationError()
            previous = event["sha256"]
            revision = event["revision"]
        revisions = {
            (r["case_id"], r["revision"], r["sha256"]) for r in snapshot["decision_revisions"]
        }
        if any(
            (r["case_id"], r["revision"], r["sha256"]) not in revisions
            for r in snapshot["approvals"]
        ):
            raise AuditVerificationError()
        return {
            "verified": True,
            "sha256": pack["sha256"],
            "tenant_id": snapshot["tenant_id"],
            "events": len(snapshot["events"]),
            "decision_revisions": len(revisions),
            "key_fingerprint": pack["key_fingerprint"],
        }
    except (ValueError, TypeError, KeyError, InvalidSignature):
        raise AuditVerificationError() from None
