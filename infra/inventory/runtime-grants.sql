-- Setup/replay is atomic, including replacing guards for an existing runtime group.
BEGIN;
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
-- Stable principals cannot be reassigned, including by a runtime group member.
-- This guard permits the no-op column privilege PostgreSQL needs for row locking.
CREATE OR REPLACE FUNCTION inventory.reject_identity_reassignment() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF to_jsonb(NEW)->TG_ARGV[0] IS DISTINCT FROM to_jsonb(OLD)->TG_ARGV[0] THEN
  RAISE EXCEPTION 'principal_identity_immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS inventory_preserve_identity ON public.users;
CREATE TRIGGER inventory_preserve_identity BEFORE UPDATE OF id ON public.users
 FOR EACH ROW EXECUTE FUNCTION inventory.reject_identity_reassignment('id');
DROP TRIGGER IF EXISTS inventory_preserve_grantee ON inventory.grants;
CREATE TRIGGER inventory_preserve_grantee BEFORE UPDATE OF actor_id ON inventory.grants
 FOR EACH ROW EXECUTE FUNCTION inventory.reject_identity_reassignment('actor_id');
-- PostgreSQL requires UPDATE on at least one column for SELECT ... FOR SHARE.
-- Only identity columns receive it: role, enabled, duties and source grants stay read-only.
GRANT UPDATE(id) ON public.users TO evidenceguard_inventory_runtime;
GRANT UPDATE(actor_id) ON inventory.grants TO evidenceguard_inventory_runtime;
COMMIT;
