"""Signed erasure intents plus a separately retained completeness checkpoint.

The checkpoint and signing key are outside both the database and backup/journal directories.
Prepared intents never authorise restore-time deletion until committed or reconciled.
"""

import base64
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from evidenceguard_domain.enterprise import canonical, sha
from evidenceguard_observability.audit_signing import sign_pack


def _public(private: bytes) -> bytes:
    key = serialization.load_pem_private_key(private, password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _envelope(data: dict[str, Any], private: bytes) -> dict[str, Any]:
    result = sign_pack(data, private)
    result["schema"] = "evidenceguard.signed-journal.v1"
    return result


def _verify(row: dict[str, Any], public: bytes) -> dict[str, Any]:
    try:
        key = serialization.load_pem_public_key(public)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError()
        fingerprint = hashlib.sha256(
            key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).hexdigest()
        if (
            set(row) != {"schema", "snapshot", "sha256", "key_fingerprint", "signature"}
            or row["schema"] != "evidenceguard.signed-journal.v1"
            or row["key_fingerprint"] != fingerprint
            or sha(row["snapshot"]) != row["sha256"]
        ):
            raise ValueError()
        key.verify(base64.b64decode(row["signature"], validate=True), canonical(row["snapshot"]))
        return row["snapshot"]  # type: ignore[no-any-return]
    except Exception:
        raise ValueError("erasure_journal_verification_failed") from None


def _atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name("." + path.name + "." + str(uuid4()) + ".tmp")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if temp.exists():
            temp.unlink()


def _head(tenant: UUID) -> Path:
    return Path(os.environ.get("EG_PRIVACY_CHECKPOINT_DIR", ".local/privacy-checkpoints")) / (
        str(tenant) + ".json"
    )


def initialize(tenant: UUID, journal_id: UUID, private: bytes, *, first_key: bool) -> None:
    folder = Path(os.environ.get("EG_PRIVACY_LEDGER_DIR", ".local/privacy-ledger")) / str(tenant)
    head = _head(tenant)
    if head.exists():
        _load(folder, _public(private), tenant, journal_id, allow_prepared=True)
        return
    # Only explicit first-key provisioning may create an authenticated empty journal.
    # Re-running setup after checkpoint loss must not bless an empty replacement.
    if not first_key or folder.exists():
        raise ValueError("trusted_journal_checkpoint_required")
    folder.mkdir(parents=True, mode=0o700)
    checkpoint = {
        "schema": "evidenceguard.journal-checkpoint.v1",
        "tenant_id": str(tenant),
        "journal_id": str(journal_id),
        "revision": 1,
        "records": {},
    }
    _atomic(head, canonical(_envelope(checkpoint, private)))


def _catalog(envelope: dict[str, Any]) -> dict[str, Any]:
    row = envelope["snapshot"]
    return {
        "sha256": sha(envelope),
        "revision": row["revision"],
        "status": row["status"],
        "subject_id": row["subject_id"],
    }


def _load(
    folder: Path, public: bytes, tenant: UUID, journal_id: UUID, *, allow_prepared: bool
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    if not folder.is_dir() or not _head(tenant).is_file():
        raise ValueError("trusted_journal_checkpoint_required")
    checkpoint = _verify(json.loads(_head(tenant).read_bytes()), public)
    if (
        checkpoint.get("schema") != "evidenceguard.journal-checkpoint.v1"
        or checkpoint.get("tenant_id") != str(tenant)
        or checkpoint.get("journal_id") != str(journal_id)
    ):
        raise ValueError("journal_scope_mismatch")
    files = {p.stem: p for p in folder.glob("*.json")}
    expected = checkpoint["records"]
    if set(files) != set(expected):
        raise ValueError("incomplete_erasure_journal")
    records = {}
    for identity, path in files.items():
        if path.stat().st_size > 8192:
            raise ValueError("erasure_journal_invalid")
        envelope = json.loads(path.read_bytes())
        if _catalog(envelope) != expected[identity]:
            raise ValueError("erasure_checkpoint_mismatch")
        data = _verify(envelope, public)
        if (
            data.get("schema") != "evidenceguard.erasure-intent.v1"
            or data.get("tenant_id") != str(tenant)
            or data.get("journal_id") != str(journal_id)
            or data.get("request_id") != identity
            or data.get("status") not in {"prepared", "committed", "aborted"}
        ):
            raise ValueError("erasure_journal_invalid")
        UUID(data["subject_id"])
        UUID(identity)
        if data["status"] == "prepared" and not allow_prepared:
            raise ValueError("unresolved_erasure_intent")
        records[identity] = data
    return checkpoint, records


def update(
    tenant: UUID,
    subject: UUID,
    request: UUID,
    journal_id: UUID,
    status: Literal["prepared", "committed", "aborted"],
) -> None:
    key_path = os.environ.get("EG_ENTERPRISE_SIGNING_KEY")
    if not key_path:
        raise ValueError("external_erasure_journal_required")
    private = Path(key_path).read_bytes()
    folder = Path(os.environ.get("EG_PRIVACY_LEDGER_DIR", ".local/privacy-ledger")) / str(tenant)
    checkpoint, records = _load(folder, _public(private), tenant, journal_id, allow_prepared=True)
    identity = str(request)
    prior = records.get(identity)
    if prior and prior["subject_id"] != str(subject):
        raise ValueError("erasure_journal_conflict")
    if status == "committed" and prior and prior["status"] not in {"prepared", "committed"}:
        raise ValueError("prepared_erasure_intent_required")
    if status != "prepared" and prior is None:
        raise ValueError("erasure_intent_required")
    if prior and prior["status"] == status:
        return
    if prior and prior["status"] == "committed" and status != "committed":
        raise ValueError("erasure_commit_is_final")
    data = {
        "schema": "evidenceguard.erasure-intent.v1",
        "tenant_id": str(tenant),
        "journal_id": str(journal_id),
        "subject_id": str(subject),
        "request_id": identity,
        "status": status,
        "revision": 1 if prior is None else prior["revision"] + 1,
    }
    envelope = _envelope(data, private)
    _atomic(folder / (identity + ".json"), canonical(envelope))
    # A crash between these atomic writes fails verification closed. Operators reconcile
    # against the database; readers never infer completeness by scanning surviving files.
    checkpoint["records"][identity] = _catalog(envelope)
    checkpoint["revision"] += 1
    _atomic(_head(tenant), canonical(_envelope(checkpoint, private)))


def read_tombstones(
    folder: Path, public: bytes, tenant: UUID, journal_id: UUID
) -> tuple[UUID, ...]:
    _checkpoint, records = _load(folder, public, tenant, journal_id, allow_prepared=False)
    return tuple(
        sorted(
            {UUID(row["subject_id"]) for row in records.values() if row["status"] == "committed"}
        )
    )


def pending(
    folder: Path, public: bytes, tenant: UUID, journal_id: UUID
) -> tuple[dict[str, Any], ...]:
    _checkpoint, records = _load(folder, public, tenant, journal_id, allow_prepared=True)
    return tuple(row for row in records.values() if row["status"] == "prepared")


def reconcile(
    tenant: UUID,
    journal_id: UUID,
    private: bytes,
    decide: "Callable[[UUID, UUID], Literal['committed','aborted']]",
) -> dict[str, int]:
    """Explicit operator repair under the tenant DB lock, using committed DB state.

    Missing checkpoint/catalogued files cannot be repaired by blessing surviving files.
    Atomic-write interruptions may be repaired only with authentic records and DB decisions.
    """
    public = _public(private)
    head = _head(tenant)
    folder = Path(os.environ.get("EG_PRIVACY_LEDGER_DIR", ".local/privacy-ledger")) / str(tenant)
    if not head.is_file() or not folder.is_dir():
        raise ValueError("trusted_journal_checkpoint_required")
    checkpoint = _verify(json.loads(head.read_bytes()), public)
    if checkpoint.get("tenant_id") != str(tenant) or checkpoint.get("journal_id") != str(
        journal_id
    ):
        raise ValueError("journal_scope_mismatch")
    actual = {p.stem: p for p in folder.glob("*.json")}
    if not set(checkpoint["records"]).issubset(actual):
        raise ValueError("incomplete_erasure_journal")
    counts = {"committed": 0, "aborted": 0}
    catalog = {}
    for request, path in actual.items():
        data = _verify(json.loads(path.read_bytes()), public)
        if (
            data.get("tenant_id") != str(tenant)
            or data.get("journal_id") != str(journal_id)
            or data.get("request_id") != request
            or data.get("schema") != "evidenceguard.erasure-intent.v1"
        ):
            raise ValueError("erasure_journal_invalid")
        expected = checkpoint["records"].get(request)
        current = _catalog(json.loads(path.read_bytes()))
        if expected is None:
            if data["revision"] != 1 or data["status"] != "prepared":
                raise ValueError("uncheckpointed_erasure_transition")
        elif current != expected:
            # Repair only the next authentic forward transition, never an old signed copy.
            allowed = {"prepared": {"committed", "aborted"}, "aborted": {"prepared"}}
            if (
                data["subject_id"] != expected["subject_id"]
                or data["revision"] != expected["revision"] + 1
                or data["status"] not in allowed.get(expected["status"], set())
            ):
                raise ValueError("erasure_journal_replay_or_downgrade")
        outcome = decide(UUID(data["subject_id"]), UUID(request))
        if data["status"] == "committed" and outcome != "committed":
            raise ValueError("database_precedes_committed_erasure")
        if data["status"] != outcome:
            data["revision"] += 1
        data["status"] = outcome
        encoded = _envelope(data, private)
        _atomic(path, canonical(encoded))
        catalog[request] = _catalog(encoded)
        counts[outcome] += 1
    checkpoint["records"] = catalog
    checkpoint["revision"] += 1
    _atomic(head, canonical(_envelope(checkpoint, private)))
    return counts
