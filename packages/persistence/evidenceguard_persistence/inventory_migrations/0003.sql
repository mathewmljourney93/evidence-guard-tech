CREATE TABLE IF NOT EXISTS inventory.source_reservations (
 tenant_id uuid NOT NULL, case_id uuid NOT NULL, generation integer NOT NULL,
 author_id uuid NOT NULL, request_id uuid NOT NULL, input_sha256 text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,case_id,generation), UNIQUE(tenant_id,request_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id),
 FOREIGN KEY(tenant_id,author_id) REFERENCES public.users(tenant_id,id)
);
CREATE TRIGGER inventory_immutable_source_reservations
 BEFORE UPDATE OR DELETE OR TRUNCATE ON inventory.source_reservations
 FOR EACH STATEMENT EXECUTE FUNCTION inventory.immutable_history();
INSERT INTO inventory.schema_version(version) VALUES(3) ON CONFLICT DO NOTHING;
