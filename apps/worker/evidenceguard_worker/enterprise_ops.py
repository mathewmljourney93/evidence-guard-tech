"""Actual encrypted PostgreSQL backup/restore exercises on guarded disposable targets."""

import argparse
import base64
import json
import os
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session, sessionmaker

from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.enterprise import canonical, sha
from evidenceguard_observability.privacy_ledger import read_tombstones
from evidenceguard_persistence import enterprise as store
from evidenceguard_persistence import inventory
from evidenceguard_persistence.accounts import demo_tenant_id
from evidenceguard_persistence.db import create_db_engine, create_session_factory, transaction
from evidenceguard_persistence.settings import (
    DatabaseSettings,
    load_database_settings,
    parse_postgres_url,
)

MAX_DUMP = 32 * 1024 * 1024


def _binary(name: str) -> str:
    configured = os.environ.get("EG_POSTGRES_BIN")
    found = (
        str(Path(configured) / (name + ".exe" if os.name == "nt" else name))
        if configured
        else shutil.which(name)
    )
    if not found or not Path(found).is_file():
        raise ValueError("postgres_client_tools_required")
    return found


def _environment(url: URL) -> dict[str, str]:
    result = dict(os.environ)
    result.update(
        {
            "PGHOST": str(url.host),
            "PGPORT": str(url.port or 5432),
            "PGUSER": str(url.username),
            "PGPASSWORD": str(url.password or ""),
            "PGDATABASE": str(url.database),
            "PGCONNECT_TIMEOUT": "10",
        }
    )
    if "sslmode" in url.query:
        result["PGSSLMODE"] = str(url.query["sslmode"])
    return result


def manifest(session: Session, tenant: UUID) -> dict[str, Any]:
    rows = {}
    for label, query in (
        (
            "revisions",
            (
                """
                SELECT case_id,revision,sha256 FROM inventory.revisions WHERE tenant_id=:t ORDER
                BY case_id,revision
                """
            ),
        ),
        (
            "approvals",
            (
                """
                SELECT case_id,revision,sha256,actor_id,decision FROM inventory.approvals WHERE
                tenant_id=:t ORDER BY case_id, revision
                """
            ),
        ),
        (
            "enterprise_audit",
            "SELECT revision,sha256 FROM enterprise.audit WHERE tenant_id=:t ORDER BY sequence",
        ),
        (
            "control_history",
            (
                """
                SELECT id,revision,sha256 FROM enterprise.control_history WHERE tenant_id=:t
                ORDER BY id,revision
                """
            ),
        ),
        (
            "privacy",
            (
                """
                SELECT s.id,s.state,count(o.id) AS objects,count(o.embedding) AS vectors FROM
                enterprise.subjects s LEFT JOIN enterprise.personal_objects o ON
                o.tenant_id=s.tenant_id AND o.subject_id=s.id WHERE s.tenant_id=:t GROUP BY
                s.tenant_id, s.id ORDER BY s.id
                """
            ),
        ),
    ):
        rows[label] = [dict(x) for x in session.execute(text(query), {"t": tenant}).mappings()]
    result: dict[str, Any] = json.loads(json.dumps(rows, default=str))
    return result


def database_manifest(session: Session) -> dict[str, Any]:
    states = store._rows(
        session, "SELECT tenant_id,journal_id FROM enterprise.state ORDER BY tenant_id"
    )
    tenants = {
        str(row["tenant_id"]): {
            "journal_id": str(row["journal_id"]),
            "state": manifest(session, row["tenant_id"]),
        }
        for row in states
    }
    tables = session.execute(
        text("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")
    ).scalars()
    counts = {}
    for name in tables:
        quoted = '"' + name.replace('"', '""') + '"'
        counts[name] = session.execute(text(f"SELECT count(*) FROM public.{quoted}")).scalar_one()
    return {"enterprise_tenants": tenants, "public_table_counts": counts}


def backup(
    factory: sessionmaker[Session], url: URL, tenant: UUID, target: Path, key: bytes
) -> dict[str, Any]:
    if len(key) != 32:
        raise ValueError("invalid_backup_key")
    # pg_dump is consistent internally. Quiesce mutating operators for this rehearsal;
    # take the manifest from the very same PostgreSQL snapshot as the dump.
    with transaction(factory) as session:
        session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
        snapshot = session.execute(text("SELECT pg_export_snapshot()")).scalar_one()
        source = database_manifest(session)
        if str(tenant) not in source["enterprise_tenants"]:
            raise ValueError("backup_tenant_missing")
        stamp = datetime.now(UTC).isoformat()
        completed = subprocess.run(
            [
                _binary("pg_dump"),
                "--format=custom",
                "--no-owner",
                "--no-acl",
                "--snapshot",
                snapshot,
            ],
            env=_environment(url),
            capture_output=True,
            timeout=90,
            check=False,
        )
        if completed.returncode or len(completed.stdout) > MAX_DUMP:
            raise ValueError("postgres_backup_failed")
    nonce = os.urandom(12)
    metadata = {
        "schema": "evidenceguard.encrypted-pg-backup.v1",
        "tenant_id": str(tenant),
        "created_at": stamp,
        "manifest": source,
    }
    encrypted = AESGCM(key).encrypt(nonce, completed.stdout, canonical(metadata))
    artifact = {
        **metadata,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(encrypted).decode(),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(canonical(artifact))
    return {"sha256": sha(artifact), "created_at": stamp, "manifest_sha256": sha(source)}


def restore(
    artifact_path: Path,
    key: bytes,
    target_url: URL,
    source_url: URL,
    tenant: UUID,
    public: bytes,
    ledger: Path,
) -> dict[str, Any]:
    if (
        not (target_url.database or "").endswith("_restore_test")
        or target_url.database == source_url.database
        or target_url.host != source_url.host
        or target_url.port != source_url.port
    ):
        raise ValueError("disposable_restore_target_required")
    source_settings = DatabaseSettings.model_validate(
        {"database_url": source_url.render_as_string(hide_password=False)}
    )
    source_engine = create_db_engine(source_settings)
    try:
        with source_engine.begin() as connection:
            # Freeze live erasure authority across journal read, replay and receipt creation.
            # The returned receipt is current at this transaction's release point. A future
            # erasure still requires journal replay before any later restore promotion.
            connection.execute(
                text("SELECT tenant_id FROM enterprise.state ORDER BY tenant_id FOR UPDATE")
            ).all()
            return _restore_locked(
                artifact_path, key, target_url, source_url, tenant, public, ledger
            )
    finally:
        source_engine.dispose()


def _restore_locked(
    artifact_path: Path,
    key: bytes,
    target_url: URL,
    source_url: URL,
    tenant: UUID,
    public: bytes,
    ledger: Path,
) -> dict[str, Any]:
    if (
        not (target_url.database or "").endswith("_restore_test")
        or target_url.database == source_url.database
        or target_url.host != source_url.host
        or target_url.port != source_url.port
    ):
        raise ValueError("disposable_restore_target_required")
    if artifact_path.stat().st_size > MAX_DUMP * 2:
        raise ValueError("backup_too_large")
    artifact = json.loads(artifact_path.read_bytes())
    if artifact["schema"] != "evidenceguard.encrypted-pg-backup.v1" or artifact["tenant_id"] != str(
        tenant
    ):
        raise ValueError("backup_scope_mismatch")
    metadata = {k: v for k, v in artifact.items() if k not in {"nonce", "ciphertext"}}
    raw = AESGCM(key).decrypt(
        base64.b64decode(artifact["nonce"], validate=True),
        base64.b64decode(artifact["ciphertext"], validate=True),
        canonical(metadata),
    )
    tombstones = {
        scope: read_tombstones(ledger.parent / scope, public, UUID(scope), UUID(info["journal_id"]))
        for scope, info in artifact["manifest"]["enterprise_tenants"].items()
    }
    settings = DatabaseSettings.model_validate(
        {"database_url": target_url.render_as_string(hide_password=False)}
    )
    engine = create_db_engine(settings)
    try:
        with engine.connect() as connection:
            count = connection.execute(
                text(
                    """
                    SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN
                    ('pg_catalog', 'information_schema')
                    """
                )
            ).scalar_one()
            if count:
                raise ValueError("restore_target_must_be_empty")
        start = time.monotonic()
        completed = subprocess.run(
            [
                _binary("pg_restore"),
                "--no-owner",
                "--no-acl",
                "--exit-on-error",
                "--dbname",
                str(target_url.database),
            ],
            input=raw,
            env=_environment(target_url),
            capture_output=True,
            timeout=90,
            check=False,
        )
        if completed.returncode:
            raise ValueError("postgres_restore_failed")
        factory = create_session_factory(engine)
        with transaction(factory) as session:
            # Apply externally retained signed deletion markers before any restored content
            # becomes eligible for operator promotion. Old backups cannot revive these rows.
            for scope, subjects in tombstones.items():
                for subject in subjects:
                    session.execute(
                        text(
                            "DELETE FROM enterprise.personal_objects WHERE tenant_id=:t "
                            "AND subject_id=:s"
                        ),
                        {"t": UUID(scope), "s": subject},
                    )
                    session.execute(
                        text(
                            "UPDATE enterprise.subjects SET state='erased' WHERE "
                            "tenant_id=:t AND id=:s"
                        ),
                        {"t": UUID(scope), "s": subject},
                    )
            observed = database_manifest(session)
        expected = artifact["manifest"]
        for scope, subjects in tombstones.items():
            for row in expected["enterprise_tenants"][scope]["state"]["privacy"]:
                if UUID(row["id"]) in subjects:
                    row.update({"state": "erased", "objects": 0, "vectors": 0})
        passed = sha(expected) == sha(observed)
        if not passed:
            raise ValueError("restore_manifest_mismatch")
        return {
            "schema": "evidenceguard.recovery-receipt.v1",
            "kind": "postgres_restore",
            "passed": passed,
            "expected_manifest_sha256": sha(expected),
            "observed_manifest_sha256": sha(observed),
            "seconds": round(time.monotonic() - start, 3),
            "applied_erasure_markers": sum(len(items) for items in tombstones.values()),
            "verified_enterprise_tenants": len(tombstones),
            "backup_created_at": artifact["created_at"],
            "restored_at": datetime.now(UTC).isoformat(),
        }
    finally:
        engine.dispose()


def record(factory: sessionmaker[Session], actor: ActorContext, receipt: dict[str, Any]) -> UUID:
    identity = uuid4()
    with transaction(factory) as session:
        store.lock(session, actor, "steward")
        session.execute(
            text(
                """
                INSERT INTO enterprise.recovery_runs (tenant_id,id,kind,passed,
                manifest_sha256,receipt) VALUES(:t,:id,:k,:p,:sha,CAST(:r AS jsonb))
                """
            ),
            {
                "t": actor.tenant_id,
                "id": identity,
                "k": receipt["kind"],
                "p": receipt["passed"],
                "sha": receipt["observed_manifest_sha256"],
                "r": json.dumps(receipt),
            },
        )
        store.audit(session, actor, "recovery_exercised", identity)
    return identity


def reconcile_live(factory: sessionmaker[Session], actor: ActorContext) -> dict[str, int]:
    from evidenceguard_observability.privacy_ledger import reconcile

    with transaction(factory) as session:
        store.lock(session, actor, "steward")
        journal = store._row(
            session, "SELECT journal_id FROM enterprise.state WHERE tenant_id=:t", t=actor.tenant_id
        )["journal_id"]

        def decide(subject: UUID, request: UUID) -> Literal["committed", "aborted"]:
            rows = store._rows(
                session,
                """
                SELECT r.status,s.state FROM enterprise.erasure_requests r JOIN
                enterprise.subjects s ON s.tenant_id=r.tenant_id AND s.id=r.subject_id WHERE
                r.tenant_id=:t AND r.id=:r AND r.subject_id=:s
                """,
                t=actor.tenant_id,
                r=request,
                s=subject,
            )
            if not rows:
                raise ValueError("erasure_reconciliation_state_missing")
            if rows[0]["status"] == "completed" and rows[0]["state"] == "erased":
                return "committed"
            if rows[0]["status"] == "requested" and rows[0]["state"] == "active":
                return "aborted"
            raise ValueError("erasure_reconciliation_state_conflict")

        result = reconcile(
            actor.tenant_id,
            journal,
            Path(os.environ["EG_ENTERPRISE_SIGNING_KEY"]).read_bytes(),
            decide,
        )
        store.audit(session, actor, "erasure_intents_reconciled", actor.tenant_id)
        return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Real encrypted backup/restore rehearsal; no paid service"
    )
    parser.add_argument("command", choices=("drill", "reconcile-ledger"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    settings = load_database_settings()
    source = settings.sqlalchemy_url()
    tenant = demo_tenant_id(inventory.DEMO_SLUG)
    actor = ActorContext(
        tenant_id=tenant, actor_id=inventory.PERSONAS["steward"][0], role=Role.REVIEWER
    )
    key = Path(
        os.environ.get("EG_ENTERPRISE_BACKUP_KEY", ".local/enterprise-backup.key")
    ).read_bytes()
    public = Path(
        os.environ.get("EG_ENTERPRISE_VERIFY_KEY", ".local/enterprise-audit.pub")
    ).read_bytes()
    ledger = Path(os.environ.get("EG_PRIVACY_LEDGER_DIR", ".local/privacy-ledger")) / str(tenant)
    engine = create_db_engine(settings)
    factory = create_session_factory(engine)
    try:
        if args.command == "reconcile-ledger":
            print(json.dumps(reconcile_live(factory, actor)))
            return
        if args.output is None:
            parser.error("--output is required for drill")
        target = parse_postgres_url(os.environ["EG_RESTORE_DATABASE_URL"])
        backup(factory, source, tenant, args.output, key)
        result = restore(args.output, key, target, source, tenant, public, ledger)
        result["id"] = str(record(factory, actor, result))
        args.output.with_suffix(".receipt.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, sort_keys=True))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
