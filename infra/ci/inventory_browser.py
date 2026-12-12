"""Browser acceptance of the connected local workspace, using an isolated synthetic database."""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import urlopen

from alembic import command
from playwright.sync_api import expect, sync_playwright
from sqlalchemy import text

from evidenceguard_persistence.db import create_db_engine, create_session_factory
from evidenceguard_persistence.inventory import migrate_inventory, seed_workspace
from evidenceguard_persistence.migration_config import alembic_config
from evidenceguard_persistence.settings import load_database_settings
from evidenceguard_worker.registry import HandlerRegistry
from evidenceguard_worker.review_wiring import build_inventory_handler
from evidenceguard_worker.runtime import DatabaseJobStore, run_worker


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots", default=".local/inventory-browser")
    parser.add_argument("--receipt", default=".local/inventory-browser-receipt.json")
    args = parser.parse_args()
    settings = load_database_settings()
    url = settings.sqlalchemy_url()
    if not (url.database or "").endswith("_browser_test"):
        raise SystemExit("Use a dedicated database ending _browser_test.")
    engine = create_db_engine(settings)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA IF EXISTS inventory CASCADE"))
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    command.upgrade(alembic_config(database_url=url), "head")
    factory = create_session_factory(engine)
    migrate_inventory(factory)
    seed_workspace(factory)
    registry = HandlerRegistry([("inventory_recompute", build_inventory_handler(factory))])
    for _ in range(12):
        run_worker(DatabaseJobStore(factory), registry, once=True)
    output = Path(args.screenshots)
    output.mkdir(parents=True, exist_ok=True)
    Path(".local").mkdir(exist_ok=True)
    api_log = Path(".local/inventory-browser-api.log").open("w")  # noqa: SIM115 - closed in finally
    worker_log = Path(".local/inventory-browser-worker.log").open("w")  # noqa: SIM115 - closed in finally
    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "evidenceguard_api.inventory_app",
            "serve",
            "--demo",
            "--port",
            "39417",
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
        base = "http://127.0.0.1:39417"
        for _ in range(100):
            try:
                with urlopen(base + "/healthz", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("browser_api_start_failed")
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"),
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            page = browser.new_page(viewport={"width": 1512, "height": 1100}, device_scale_factor=1)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base, wait_until="networkidle")
            page.get_by_role("button", name="Open workspace").click()
            page.get_by_role("heading", name="Inventory decisions", exact=True).wait_for()
            page.screenshot(path=str(output / "01-decision-queue.png"), full_page=True)
            page.locator("#queue-search").fill("SKU-A")
            assert page.locator("tbody tr").count() == 1
            page.locator("tbody tr").first.click()
            page.get_by_role("heading", name="Reorder 55 units.", exact=True).wait_for()
            case = page.request.get(base + "/v1/inventory/cases").json()["items"][0]
            initial = page.request.get(base + "/v1/inventory/cases/" + case["id"]).json()
            page.screenshot(path=str(output / "02-decision-review.png"), full_page=True)
            page.get_by_role("tab", name="Evidence & lineage").click()
            page.locator('[data-source="supplier-record"]').click()
            page.get_by_role("heading", name="Restricted evidence", exact=True).wait_for()
            page.screenshot(path=str(output / "03-access-denied.png"), full_page=True)
            page.get_by_role("button", name="Close dialog").click()
            page.locator("#profile-button").click()
            page.locator('[data-switch="steward"]').click()
            page.locator('[data-source="supplier-record"]').wait_for()
            page.locator('[data-source="supplier-record"]').click()
            page.get_by_role("heading", name="Supplier lead-time record", exact=True).wait_for()
            assert "Northstar Textiles" in page.locator(".record-body").inner_text()
            page.screenshot(path=str(output / "04-authorised-evidence.png"), full_page=True)
            page.get_by_role("button", name="Close dialog").click()
            page.locator("#profile-button").click()
            page.locator('[data-switch="approver"]').click()
            page.locator("#approve-revision").wait_for()
            page.locator("#approve-revision").click()
            expect(page.locator("#export-decision")).to_be_enabled()
            with page.expect_download() as download_info:
                page.locator("#export-decision").click()
            released = json.loads(Path(download_info.value.path()).read_text())
            assert released["quantity"] == 55 and "supplier" not in json.dumps(released)
            page.locator("#profile-button").click()
            page.locator('[data-switch="planner"]').click()
            page.locator("#case-delay").wait_for()
            page.locator("#case-delay").click()
            page.locator("#delay-days").fill("14")
            page.locator("#confirm-delay").click()
            page.get_by_role("heading", name="Reorder 125 units.", exact=True).wait_for(
                timeout=20000
            )
            stale = page.request.post(
                base + f"/v1/inventory/cases/{case['id']}/export",
                data={"revision": initial["revision"], "sha256": initial["revision_sha256"]},
                headers={"X-Inventory-Action": "1"},
            )
            assert stale.status == 409
            page.get_by_role("tab", name="Revision history").click()
            page.locator('[data-compare="1"]').click()
            page.get_by_role("heading", name="Revision comparison", exact=True).wait_for()
            page.screenshot(path=str(output / "05-revision-comparison.png"), full_page=True)
            page.get_by_role("button", name="Close dialog").click()
            page.locator("#profile-button").click()
            page.locator('[data-switch="approver"]').click()
            page.locator("#approve-revision").wait_for()
            page.locator("#approve-revision").click()
            expect(page.locator("#export-decision")).to_be_enabled()
            final = page.request.get(base + "/v1/inventory/cases/" + case["id"]).json()
            with page.expect_download() as final_download:
                page.locator("#export-decision").click()
            final_release = json.loads(Path(final_download.value.path()).read_text())
            assert final_release["quantity"] == 125
            assert final_release["revision_sha256"] == final["revision_sha256"]
            assert final_release["approver_id"] != final["author_id"]
            assert "supplier" not in json.dumps(final_release)
            page.get_by_role("tab", name="Forecast & rule").click()
            page.screenshot(path=str(output / "06-approved-decision.png"), full_page=True)
            page.get_by_role("link", name="Pipeline runs", exact=True).click()
            page.get_by_role("heading", name="Pipeline runs", exact=True).wait_for()
            page.screenshot(path=str(output / "07-pipeline-runs.png"), full_page=True)
            page.get_by_role("link", name="Audit trail", exact=True).click()
            page.get_by_role("heading", name="Audit trail", exact=True).wait_for()
            page.screenshot(path=str(output / "08-audit-trail.png"), full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            page.get_by_role("link", name="Decision queue").click()
            page.get_by_role("heading", name="Inventory decisions", exact=True).wait_for()
            page.screenshot(path=str(output / "09-mobile-queue.png"), full_page=True)
            assert errors == [], errors
            browser.close()
        receipt = {
            "proof_level": "verified locally",
            "recorded_at": datetime.now(UTC).isoformat(),
            "browser": "chromium",
            "steps_passed": 19,
            "page_errors": 0,
            "stale_export_status": 409,
            "screenshots": 9,
            "case_id": case["id"],
            "initial": {
                "expected_quantity": 55,
                "observed_quantity": released["quantity"],
                "revision_sha256": initial["revision_sha256"],
                "pipeline_run_id": initial["pipeline_run_id"],
            },
            "changed": {
                "expected_quantity": 125,
                "observed_quantity": final_release["quantity"],
                "revision_sha256": final["revision_sha256"],
                "pipeline_run_id": final["pipeline_run_id"],
                "forecast_run_id": final["forecast_run_id"],
                "dataset_sha256": final["dataset_sha256"],
                "independent_approval": True,
            },
        }
        receipt_path = Path(args.receipt)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps(receipt))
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


if __name__ == "__main__":
    main()
