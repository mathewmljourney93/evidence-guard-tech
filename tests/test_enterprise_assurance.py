"""Offline assurance and independent signed-package verification."""

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from evidenceguard_agents.providers import inventory_explanation
from evidenceguard_domain.enterprise import (
    ControlEvidence,
    ReleaseConfig,
    assurance_fixture_digest,
    sha,
)
from evidenceguard_observability.audit_signing import AuditVerificationError, sign_pack, verify_pack
from evidenceguard_worker.enterprise_assurance import evaluate


@pytest.mark.parametrize("profile", ["strict-template-v1", "strict-template-v2"])
def test_safe_candidates_pass_the_real_validation_boundary(profile: str) -> None:
    config = ReleaseConfig.model_validate({"profile": profile})
    report = evaluate(config, uuid4(), uuid4(), inventory_explanation)
    assert report.passed and report.fixture_sha256 == assurance_fixture_digest()
    assert len(report.cases) == 7


@pytest.mark.parametrize("profile", ["unsafe-test-fixture", "leaky-test-fixture"])
def test_numeric_and_projection_regressions_block_release(profile: str) -> None:
    report = evaluate(
        ReleaseConfig.model_validate({"profile": profile}), uuid4(), uuid4(), inventory_explanation
    )
    assert not report.passed
    if profile == "leaky-test-fixture":
        injection = next(c for c in report.cases if c.name == "injection_projection")
        assert injection.observed == "accepted" and not injection.projection_safe
    else:
        assert next(c for c in report.cases if c.name == "benign").observed == "rejected"


def keys() -> tuple[bytes, bytes]:
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


def test_signed_pack_needs_external_trust_and_complete_history() -> None:
    private, public = keys()
    tenant = str(uuid4())
    event = {
        "tenant_id": tenant,
        "actor_id": str(uuid4()),
        "event": "control_revised",
        "resource_id": str(uuid4()),
        "revision": 2,
        "previous_sha256": "0" * 64,
        "created_at": datetime.now(UTC).isoformat(),
    }
    event["sha256"] = sha(event)
    snapshot = {
        "schema": "evidenceguard.audit-pack.v1",
        "tenant_id": tenant,
        "created_at": datetime.now(UTC).isoformat(),
        "events": [event],
        "control_history": [],
        "decision_revisions": [],
        "approvals": [],
    }
    pack = sign_pack(snapshot, private)
    assert verify_pack(pack, public)["verified"]
    assert "public_key" not in pack
    with pytest.raises(AuditVerificationError):
        verify_pack(pack, keys()[1])
    broken = sign_pack({**snapshot, "events": [{**event, "previous_sha256": "f" * 64}]}, private)
    with pytest.raises(AuditVerificationError):
        verify_pack(broken, public)
    truncated = {**pack, "snapshot": {**snapshot, "events": []}}
    with pytest.raises(AuditVerificationError):
        verify_pack(truncated, public)


def test_control_artifact_times_are_aware_and_classification_is_fixed() -> None:
    with pytest.raises(ValidationError):
        ControlEvidence(source_id="record", sha256="0" * 64, valid_until=datetime(2026, 12, 12))
    with pytest.raises(ValidationError):
        ControlEvidence.model_validate(
            {
                "source_id": "record",
                "sha256": "0" * 64,
                "valid_until": datetime.now(UTC),
                "classification": "internal",
            }
        )


def test_reconciliation_cannot_downgrade_a_checkpointed_commit(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceguard_observability import privacy_ledger as ledger

    private, public = keys()
    tenant, journal, subject, request = (uuid4() for _ in range(4))
    signing = tmp_path / "private.pem"
    signing.write_bytes(private)
    monkeypatch.setenv("EG_ENTERPRISE_SIGNING_KEY", str(signing))
    monkeypatch.setenv("EG_PRIVACY_LEDGER_DIR", str(tmp_path / "ledger"))
    monkeypatch.setenv("EG_PRIVACY_CHECKPOINT_DIR", str(tmp_path / "checkpoints"))
    ledger.initialize(tenant, journal, private, first_key=True)
    ledger.update(tenant, subject, request, journal, "prepared")
    folder = tmp_path / "ledger" / str(tenant)
    marker = folder / (str(request) + ".json")
    prepared = marker.read_bytes()
    ledger.update(tenant, subject, request, journal, "committed")
    committed = marker.read_bytes()
    marker.write_bytes(prepared)
    with pytest.raises(ValueError, match="replay_or_downgrade"):
        ledger.reconcile(tenant, journal, private, lambda _s, _r: "aborted")
    marker.write_bytes(committed)
    assert ledger.read_tombstones(folder, public, tenant, journal) == (subject,)


def test_reconciliation_repairs_only_a_forward_interrupted_write(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch
) -> None:
    from evidenceguard_observability import privacy_ledger as ledger

    private, public = keys()
    tenant, journal, subject, request = (uuid4() for _ in range(4))
    signing = tmp_path / "private.pem"
    signing.write_bytes(private)
    monkeypatch.setenv("EG_ENTERPRISE_SIGNING_KEY", str(signing))
    monkeypatch.setenv("EG_PRIVACY_LEDGER_DIR", str(tmp_path / "ledger"))
    monkeypatch.setenv("EG_PRIVACY_CHECKPOINT_DIR", str(tmp_path / "checkpoints"))
    ledger.initialize(tenant, journal, private, first_key=True)
    ledger.update(tenant, subject, request, journal, "prepared")
    original = ledger._atomic

    def interrupted(path: "Path", data: bytes) -> None:
        if path.parent.name == "checkpoints":
            raise OSError("interrupted_checkpoint_write")
        original(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(ledger, "_atomic", interrupted)
        with pytest.raises(OSError):
            ledger.update(tenant, subject, request, journal, "committed")
    assert ledger.reconcile(tenant, journal, private, lambda _s, _r: "committed")["committed"] == 1
    folder = tmp_path / "ledger" / str(tenant)
    assert ledger.read_tombstones(folder, public, tenant, journal) == (subject,)
