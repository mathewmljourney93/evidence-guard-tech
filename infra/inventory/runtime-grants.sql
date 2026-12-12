-- Apply as the migration owner after inventory initialisation. Grant this NOLOGIN group
-- to a separately authenticated API/worker identity; do not give runtime identities ownership.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='evidenceguard_inventory_runtime') THEN
  CREATE ROLE evidenceguard_inventory_runtime NOLOGIN;
 END IF;
END $$;
GRANT USAGE ON SCHEMA public,inventory TO evidenceguard_inventory_runtime;
GRANT SELECT ON public.tenants,public.users,public.api_keys,public.alembic_version
 TO evidenceguard_inventory_runtime;
GRANT SELECT,INSERT,UPDATE ON public.jobs TO evidenceguard_inventory_runtime;
GRANT SELECT ON inventory.grants,inventory.schema_version TO evidenceguard_inventory_runtime;
GRANT SELECT,UPDATE ON inventory.cases TO evidenceguard_inventory_runtime;
GRANT SELECT,INSERT ON inventory.imports,inventory.revisions,inventory.approvals,
 inventory.audit,inventory.source_reservations TO evidenceguard_inventory_runtime;
GRANT SELECT,INSERT,DELETE ON inventory.sessions,inventory.auth_requests
 TO evidenceguard_inventory_runtime;
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA inventory TO evidenceguard_inventory_runtime;
