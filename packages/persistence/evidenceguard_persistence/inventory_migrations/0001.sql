CREATE SCHEMA IF NOT EXISTS inventory;
CREATE TABLE IF NOT EXISTS inventory.schema_version (version integer PRIMARY KEY CHECK(version=1));
CREATE TABLE IF NOT EXISTS inventory.grants (
 tenant_id uuid NOT NULL REFERENCES public.tenants(id), actor_id uuid NOT NULL,
 duties text[] NOT NULL CHECK(duties <@ ARRAY['planner','steward','approver']::text[]),
 restricted_sources text[] NOT NULL DEFAULT '{}', enabled boolean NOT NULL DEFAULT true,
 entra_oid uuid, PRIMARY KEY(tenant_id,actor_id), UNIQUE(tenant_id,entra_oid),
 FOREIGN KEY(tenant_id,actor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS inventory.cases (
 tenant_id uuid NOT NULL REFERENCES public.tenants(id), id uuid NOT NULL,
 sku text NOT NULL, site text NOT NULL, product_name text NOT NULL, category text NOT NULL,
 site_name text NOT NULL, generation integer NOT NULL CHECK(generation>0),
 published_generation integer, current_revision integer NOT NULL DEFAULT 0,
 input_payload text NOT NULL, input_sha256 text NOT NULL CHECK(input_sha256 ~ '^[a-f0-9]{64}$'),
 fresh_until timestamptz, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,sku,site),
 CHECK(published_generation IS NULL OR published_generation<=generation)
);
CREATE TABLE IF NOT EXISTS inventory.imports (
 tenant_id uuid NOT NULL, id uuid NOT NULL, case_id uuid NOT NULL, generation integer NOT NULL,
 author_id uuid NOT NULL, request_id uuid NOT NULL, request_sha256 text NOT NULL,
 input_sha256 text NOT NULL, input_payload text NOT NULL, handoff_payload text,
 job_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,case_id,generation), UNIQUE(tenant_id,request_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id),
 FOREIGN KEY(tenant_id,author_id) REFERENCES public.users(tenant_id,id),
 FOREIGN KEY(tenant_id,job_id) REFERENCES public.jobs(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS inventory.revisions (
 tenant_id uuid NOT NULL, case_id uuid NOT NULL, revision integer NOT NULL CHECK(revision>0),
 generation integer NOT NULL, author_id uuid NOT NULL, body text NOT NULL,
 sha256 text NOT NULL CHECK(sha256 ~ '^[a-f0-9]{64}$'), quality jsonb NOT NULL,
 advisory jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,case_id,revision), UNIQUE(tenant_id,case_id,revision,sha256),
 UNIQUE(tenant_id,case_id,generation),
 FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id),
 FOREIGN KEY(tenant_id,author_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS inventory.approvals (
 tenant_id uuid NOT NULL, case_id uuid NOT NULL, revision integer NOT NULL, sha256 text NOT NULL,
 actor_id uuid NOT NULL, decision text NOT NULL CHECK(decision IN ('approved','rejected')),
 comment text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,case_id,revision),
 FOREIGN KEY(tenant_id,case_id,revision,sha256)
 REFERENCES inventory.revisions(tenant_id,case_id,revision,sha256),
 FOREIGN KEY(tenant_id,actor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS inventory.audit (
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, tenant_id uuid NOT NULL,
 case_id uuid NOT NULL, actor_id uuid NOT NULL, event text NOT NULL
 CHECK(event IN ('source_registered','computed','approved','rejected','exported','access_denied','grant_changed')),
 revision integer, sha256 text, details jsonb NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id),
 FOREIGN KEY(tenant_id,actor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS inventory.sessions (
 secret_sha256 text PRIMARY KEY CHECK(secret_sha256 ~ '^[a-f0-9]{64}$'), tenant_id uuid NOT NULL,
 actor_id uuid NOT NULL, expires_at timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,actor_id) REFERENCES inventory.grants(tenant_id,actor_id)
);
CREATE OR REPLACE FUNCTION inventory.immutable_history() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN
 RAISE EXCEPTION 'immutable_inventory_history' USING ERRCODE='23001'; END $$;
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['imports','revisions','approvals','audit'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgname='inventory_immutable_'||t) THEN
   EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE OR TRUNCATE ON inventory.%I FOR EACH STATEMENT EXECUTE FUNCTION inventory.immutable_history()', 'inventory_immutable_'||t,t);
  END IF;
 END LOOP;
END $$;
INSERT INTO inventory.schema_version(version) VALUES(1) ON CONFLICT DO NOTHING;
