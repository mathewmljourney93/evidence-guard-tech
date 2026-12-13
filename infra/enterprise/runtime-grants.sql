-- Apply as migration owner, after the inventory runtime role/identity guards exist.
BEGIN;
GRANT USAGE ON SCHEMA enterprise TO evidenceguard_inventory_runtime;
GRANT SELECT ON ALL TABLES IN SCHEMA enterprise TO evidenceguard_inventory_runtime;
GRANT UPDATE(revision,active_release_id) ON enterprise.state TO evidenceguard_inventory_runtime;
GRANT UPDATE(enabled) ON enterprise.principals TO evidenceguard_inventory_runtime;
GRANT UPDATE(enabled) ON inventory.grants TO evidenceguard_inventory_runtime;
GRANT UPDATE(revision,policy_version,evidence,valid_until,remediation)
 ON enterprise.controls TO evidenceguard_inventory_runtime;
GRANT INSERT ON enterprise.control_artifacts,enterprise.control_history,enterprise.exceptions,enterprise.exception_decisions,
 enterprise.audit,enterprise.holds,enterprise.erasure_requests,enterprise.memberships,
 enterprise.access_requests,enterprise.access_decisions,enterprise.access_revocations,
 enterprise.access_reviews,enterprise.incidents,enterprise.releases,enterprise.evaluations,
 enterprise.release_decisions TO evidenceguard_inventory_runtime;
GRANT UPDATE(state) ON enterprise.subjects TO evidenceguard_inventory_runtime;
GRANT DELETE ON enterprise.personal_objects TO evidenceguard_inventory_runtime;
GRANT UPDATE(active) ON enterprise.holds TO evidenceguard_inventory_runtime;
GRANT UPDATE(status,completed_at) ON enterprise.erasure_requests TO evidenceguard_inventory_runtime;
GRANT UPDATE(expires_at,revoked) ON enterprise.memberships TO evidenceguard_inventory_runtime;
GRANT UPDATE(status,revision,recovery_id) ON enterprise.incidents TO evidenceguard_inventory_runtime;
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA enterprise TO evidenceguard_inventory_runtime;
-- Recovery attestation INSERT stays with the operator identity. API/worker cannot fabricate it.
COMMIT;
