"""Connected enterprise acceptance: real API, worker, browser, backup and signed evidence."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

from alembic import command
from playwright.sync_api import expect, sync_playwright
from sqlalchemy import create_engine, text

from evidenceguard_api.enterprise_admin import generate_keys
from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_observability.audit_signing import verify_pack
from evidenceguard_persistence import enterprise as ent
from evidenceguard_persistence import inventory as inv
from evidenceguard_persistence.accounts import demo_tenant_id
from evidenceguard_persistence.db import create_db_engine, create_session_factory
from evidenceguard_persistence.migration_config import alembic_config
from evidenceguard_persistence.settings import load_database_settings
from evidenceguard_worker.enterprise_ops import backup, record, restore
from evidenceguard_worker.registry import HandlerRegistry
from evidenceguard_worker.review_wiring import build_enterprise_handler, build_inventory_handler
from evidenceguard_worker.runtime import DatabaseJobStore, run_worker


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots", type=Path, default=Path(".local/enterprise-browser"))
    parser.add_argument("--proofs", type=Path, default=Path(".local/enterprise-proofs"))
    args = parser.parse_args()
    settings = load_database_settings()
    url = settings.sqlalchemy_url()
    if not (url.database or "").endswith("_browser_test"):
        raise SystemExit("Dedicated _browser_test database required")
    args.screenshots.mkdir(parents=True, exist_ok=True)
    args.proofs.mkdir(parents=True, exist_ok=True)
    Path(".local").mkdir(exist_ok=True)
    secrets = tempfile.TemporaryDirectory(prefix="enterprise-browser-", dir=".local")
    secret_dir = Path(secrets.name).resolve()
    os.environ.update(
        {
            "EG_ENTERPRISE": "1",
            "EG_ENTERPRISE_SIGNING_KEY": str(secret_dir / "sign.pem"),
            "EG_ENTERPRISE_VERIFY_KEY": str(secret_dir / "audit.pub"),
            "EG_ENTERPRISE_BACKUP_KEY": str(secret_dir / "backup.key"),
            "EG_PRIVACY_LEDGER_DIR": str(secret_dir / "ledger"),
            "EG_PRIVACY_CHECKPOINT_DIR": str(secret_dir / "checkpoints"),
        }
    )
    engine = create_db_engine(settings)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA IF EXISTS enterprise CASCADE"))
        connection.execute(text("DROP SCHEMA IF EXISTS inventory CASCADE"))
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    command.upgrade(alembic_config(database_url=url), "head")
    factory = create_session_factory(engine)
    inv.migrate_inventory(factory)
    inv.seed_workspace(factory)
    ent.migrate(factory)
    ent.seed(factory)
    generate_keys()
    registry = HandlerRegistry(
        [
            (inv.KIND, build_inventory_handler(factory)),
            (ent.EVAL_KIND, build_enterprise_handler(factory)),
        ]
    )
    for _ in range(12):
        run_worker(DatabaseJobStore(factory), registry, once=True)
    api_log = Path(".local/enterprise-browser-api.log").open("w")  # noqa: SIM115
    worker_log = Path(".local/enterprise-browser-worker.log").open("w")  # noqa: SIM115
    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "evidenceguard_api.inventory_app",
            "serve",
            "--demo",
            "--enterprise",
            "--port",
            "39418",
        ],
        stdout=api_log,
        stderr=api_log,
    )
    worker = subprocess.Popen(
        [sys.executable, "-m", "evidenceguard_worker.inventory_run"],
        stdout=worker_log,
        stderr=worker_log,
    )
    try:
        base = "http://127.0.0.1:39418"
        prefix = base + "/v1/inventory/enterprise"
        for _ in range(100):
            try:
                with urlopen(base + "/healthz", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("api_start_failed")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"),
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            page = browser.new_page(viewport={"width": 1512, "height": 1100}, device_scale_factor=1)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base, wait_until="networkidle")
            page.get_by_role("button", name="Open workspace", exact=True).click()
            page.get_by_role("heading", name="Inventory decisions", exact=True).wait_for()

            def capture(name: str) -> None:
                # Capture the real screen once transient feedback has cleared.
                page.locator(".toast").last.wait_for(state="detached", timeout=10000)
                page.screenshot(path=str(args.screenshots / name), full_page=True)

            def switch(persona: str) -> None:
                if page.locator("#modal").count():
                    page.get_by_role("button", name="Close dialog", exact=True).click()
                page.locator("#profile-button").click()
                page.locator(f'[data-switch="{persona}"]').click()
                page.locator("#profile-button").wait_for()

            def go(label: str, title: str) -> None:
                page.get_by_role("link", name=label, exact=True).click()
                page.get_by_role("heading", name=title, exact=True).wait_for()

            def action(name: str, identity: str | None = None) -> None:
                selector = f'[data-action="{name}"]' + (
                    f'[data-id="{identity}"]' if identity else ""
                )
                page.locator(selector).first.click()

            def confirm() -> None:
                page.locator("#enterprise-confirm").click()

            switch("steward")
            go("Controls & evidence", "Controls & evidence")
            control = page.request.get(prefix + "/controls").json()["items"][0]
            case = page.request.get(base + "/v1/inventory/cases/" + control["case_id"]).json()
            action("artifact", control["id"])
            page.get_by_role("heading", name="Restricted control evidence", exact=True).wait_for()
            assert "Entirely synthetic" in page.locator(".modal-body").inner_text()
            page.get_by_role("button", name="Close dialog", exact=True).click()
            action("expire", control["id"])
            confirm()
            expect(page.get_by_text("expired", exact=True)).to_be_visible()
            release = {"revision": case["revision"], "sha256": case["revision_sha256"]}
            switch("approver")
            assert (
                page.request.post(
                    base + f"/v1/inventory/cases/{case['id']}/decision",
                    data={**release, "decision": "approved", "comment": ""},
                    headers={"X-Inventory-Action": "1"},
                ).status
                == 200
            )
            blocked = page.request.post(
                base + f"/v1/inventory/cases/{case['id']}/export",
                data=release,
                headers={"X-Inventory-Action": "1"},
            )
            assert blocked.status == 409
            switch("steward")
            action("exception", control["id"])
            confirm()
            expect(page.get_by_text("awaiting independent approval", exact=True)).to_be_visible()
            switch("approver")
            action("approve-exception")
            expect(page.get_by_text("approved", exact=True)).to_be_visible()
            assert (
                page.request.post(
                    base + f"/v1/inventory/cases/{case['id']}/export",
                    data=release,
                    headers={"X-Inventory-Action": "1"},
                ).status
                == 200
            )
            capture("01-control-assurance.png")
            switch("steward")
            go("Privacy lifecycle", "Privacy lifecycle")
            initial_subject = page.request.get(prefix + "/privacy").json()["subjects"][0]
            subject = initial_subject["id"]
            action("hold", subject)
            expect(page.locator('[data-action="release-hold"]')).to_have_count(1)
            action("request", subject)
            expect(page.locator('[data-action="complete"]')).to_have_count(1)
            action("complete")
            confirm()
            expect(
                page.get_by_text(
                    "The decision or source has changed. Refresh before continuing.", exact=True
                )
            ).to_be_visible()
            capture("02-privacy-hold.png")
            switch("approver")
            action("release-hold")
            confirm()
            expect(page.get_by_text("released", exact=True)).to_be_visible()
            switch("steward")
            action("complete")
            confirm()
            expect(page.get_by_text("erased", exact=True)).to_be_visible()
            erased = next(
                s
                for s in page.request.get(prefix + "/privacy").json()["subjects"]
                if s["id"] == subject
            )
            assert erased["objects"] == 0 and erased["vectors"] == 0
            capture("03-erasure-complete.png")
            switch("planner")
            go("Access governance", "Access governance")
            planner_id = page.request.get(base + "/v1/inventory/me").json()["actor_id"]
            action("request-access")
            confirm()
            expect(page.get_by_text("requested", exact=True)).to_be_visible()
            switch("approver")
            action("approve")
            expect(page.get_by_text("approved", exact=True)).to_be_visible()
            capture("04-access-governance.png")
            switch("planner")
            allowed = page.request.get(
                base + f"/v1/inventory/cases/{case['id']}/evidence/supplier-record",
                params={"revision": case["revision"], "sha256": case["revision_sha256"]},
            )
            assert allowed.status == 200
            switch("approver")
            action("review", planner_id)
            page.locator("#access-verdict").select_option("revoke")
            confirm()
            expect(page.get_by_text("revoked", exact=True)).to_be_visible()
            switch("planner")
            denied = page.request.get(
                base + f"/v1/inventory/cases/{case['id']}/evidence/supplier-record",
                params={"revision": case["revision"], "sha256": case["revision_sha256"]},
            )
            assert denied.status == 403
            switch("steward")
            go("AI assurance", "AI assurance & releases")
            action("candidate")
            page.locator("#candidate-profile").select_option("unsafe-test-fixture")
            confirm()
            expect(page.get_by_text("checks failed", exact=True)).to_be_visible(timeout=20000)
            action("candidate")
            page.locator("#candidate-profile").select_option("strict-template-v2")
            confirm()
            expect(page.get_by_text("checks passed", exact=True)).to_be_visible(timeout=20000)
            switch("approver")
            valid = next(
                r for r in page.request.get(prefix + "/releases").json()["items"] if r["passed"]
            )
            action("activate", valid["id"])
            confirm()
            expect(page.get_by_text("active", exact=True)).to_be_visible()
            capture("05-ai-assurance.png")
            switch("steward")
            go("Operations", "Operational resilience")
            action("incident")
            confirm()
            expect(page.get_by_text("investigating", exact=True)).to_be_visible()
            # Actual encrypted dump/restore, using a newly created disposable target.
            tenant = demo_tenant_id(inv.DEMO_SLUG)
            target_name = "evidenceguard_enterprise_browser_restore_test"
            admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
            with admin.connect() as connection:
                connection.exec_driver_sql(
                    "DROP DATABASE IF EXISTS " + target_name + " WITH (FORCE)"
                )
                connection.exec_driver_sql("CREATE DATABASE " + target_name)
            try:
                artifact = secret_dir / "snapshot.pgbackup"
                key = (secret_dir / "backup.key").read_bytes()
                public = (secret_dir / "audit.pub").read_bytes()
                backup(factory, url, tenant, artifact, key)
                receipt = restore(
                    artifact,
                    key,
                    url.set(database=target_name),
                    url,
                    tenant,
                    public,
                    secret_dir / "ledger" / str(tenant),
                )
                actor = ActorContext(
                    tenant_id=tenant, actor_id=inv.PERSONAS["steward"][0], role=Role.REVIEWER
                )
                record(factory, actor, receipt)
                (args.proofs / "recovery.json").write_text(json.dumps(receipt, indent=2) + "\n")
            finally:
                with admin.connect() as connection:
                    connection.exec_driver_sql("DROP DATABASE " + target_name + " WITH (FORCE)")
                admin.dispose()
            page.reload(wait_until="networkidle")
            page.get_by_role("heading", name="Operational resilience", exact=True).wait_for()
            action("recover")
            confirm()
            expect(page.get_by_text("recovered", exact=True)).to_be_visible()
            switch("approver")
            action("close")
            expect(page.get_by_text("closed", exact=True)).to_be_visible()
            capture("06-operational-resilience.png")
            switch("steward")
            go("Controls & evidence", "Controls & evidence")
            with page.expect_download() as download:
                action("pack")
            pack = json.loads(Path(download.value.path()).read_bytes())
            proof = verify_pack(pack, (secret_dir / "audit.pub").read_bytes())
            (args.proofs / "signed-audit-pack.json").write_text(json.dumps(pack, indent=2) + "\n")
            (args.proofs / "audit-verification-key.pub").write_bytes(
                (secret_dir / "audit.pub").read_bytes()
            )
            page.set_viewport_size({"width": 390, "height": 844})
            go("AI assurance", "AI assurance & releases")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            expect(page.locator("a.nav-item.active")).to_be_in_viewport()
            capture("07-mobile-assurance.png")
            assert errors == [], errors
            checkpoints = (
                "workspace_opened",
                "restricted_control_artifact_inspected",
                "control_marked_expired",
                "decision_independently_approved",
                "expired_control_export_denied",
                "bounded_exception_requested",
                "exception_independently_approved",
                "exception_export_allowed",
                "privacy_hold_placed",
                "erasure_requested",
                "held_erasure_denied",
                "hold_independently_released",
                "linked_content_and_vectors_erased",
                "case_access_requested",
                "access_independently_approved",
                "restricted_evidence_read_allowed",
                "access_review_revoked",
                "revoked_evidence_read_denied",
                "unsafe_ai_candidate_failed",
                "strict_candidate_passed",
                "passing_release_independently_activated",
                "encrypted_backup_restored_and_compared",
                "incident_independently_closed",
                "downloaded_audit_signature_verified",
                "mobile_viewport_contained",
            )
            result = {
                "proof_level": "verified locally",
                "browser": "chromium",
                "checks_passed": len(checkpoints),
                "checkpoints": checkpoints,
                "page_errors": len(errors),
                "policy_export_blocked": blocked.status,
                "temporary_access_allowed": allowed.status,
                "revoked_access_denied": denied.status,
                "privacy_objects_removed": initial_subject["objects"] - erased["objects"],
                "active_release_id": valid["id"],
                "audit_package": proof,
                "recovery_passed": receipt["passed"],
                "screenshots": 7,
            }
            (args.proofs / "browser.json").write_text(json.dumps(result, indent=2) + "\n")
            print(json.dumps(result, sort_keys=True))
            browser.close()
    finally:
        for process in (server, worker):
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        api_log.close()
        worker_log.close()
        engine.dispose()
        secrets.cleanup()


if __name__ == "__main__":
    main()
