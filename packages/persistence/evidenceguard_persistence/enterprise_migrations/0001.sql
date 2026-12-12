CREATE SCHEMA enterprise;
CREATE TABLE enterprise.schema_version(version integer PRIMARY KEY CHECK(version=1));
INSERT INTO enterprise.schema_version VALUES(1);
CREATE TABLE enterprise.state(
 tenant_id uuid PRIMARY KEY REFERENCES public.tenants(id), revision bigint NOT NULL DEFAULT 1,
 active_release_id uuid, journal_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE enterprise.principals(
 tenant_id uuid NOT NULL, actor_id uuid NOT NULL, enabled boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,actor_id), FOREIGN KEY(tenant_id,actor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE enterprise.control_artifacts(
 tenant_id uuid NOT NULL REFERENCES enterprise.state(tenant_id),sha256 text NOT NULL,
 source_id text NOT NULL,content text NOT NULL,created_by uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,sha256)
);
CREATE TABLE enterprise.controls(
 tenant_id uuid NOT NULL, id uuid NOT NULL, case_id uuid NOT NULL, owner_id uuid NOT NULL,
 code text NOT NULL, title text NOT NULL, policy_version integer NOT NULL DEFAULT 1,
 revision integer NOT NULL DEFAULT 1, required boolean NOT NULL DEFAULT true,
 evidence jsonb, valid_until timestamptz, remediation text NOT NULL DEFAULT 'none'
 CHECK(remediation IN ('none','open','in_progress','resolved')),
 PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id),
 FOREIGN KEY(tenant_id,owner_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE enterprise.control_history(
 tenant_id uuid NOT NULL,id uuid NOT NULL,revision integer NOT NULL,body jsonb NOT NULL,
 sha256 text NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id,revision),FOREIGN KEY(tenant_id,id) REFERENCES enterprise.controls(tenant_id,id)
);
CREATE TABLE enterprise.exceptions(
 tenant_id uuid NOT NULL,id uuid NOT NULL,request_id uuid NOT NULL,control_id uuid NOT NULL,
 control_revision integer NOT NULL,case_generation integer NOT NULL,requestor_id uuid NOT NULL,
 expires_at timestamptz NOT NULL,reason text NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,request_id),
 FOREIGN KEY(tenant_id,control_id) REFERENCES enterprise.controls(tenant_id,id),
 FOREIGN KEY(tenant_id,requestor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE enterprise.exception_decisions(
 tenant_id uuid NOT NULL,exception_id uuid NOT NULL,approver_id uuid NOT NULL,
 decision text NOT NULL CHECK(decision IN ('approved','rejected')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,exception_id),FOREIGN KEY(tenant_id,exception_id) REFERENCES enterprise.exceptions(tenant_id,id)
);
CREATE TABLE enterprise.audit(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,tenant_id uuid NOT NULL,
 actor_id uuid NOT NULL,event text NOT NULL,resource_id uuid NOT NULL,revision bigint NOT NULL,
 previous_sha256 text NOT NULL,sha256 text NOT NULL,created_at timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,actor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE enterprise.subjects(
 tenant_id uuid NOT NULL REFERENCES enterprise.state(tenant_id),id uuid NOT NULL,retention_until timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'active' CHECK(state IN ('active','erased')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id)
);
CREATE TABLE enterprise.personal_objects(
 tenant_id uuid NOT NULL,id uuid NOT NULL,subject_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('document','search_fragment','derived_record')),
 content text NOT NULL,embedding vector(1024),
 search_text tsvector GENERATED ALWAYS AS(to_tsvector('simple',content)) STORED,
 PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,subject_id) REFERENCES enterprise.subjects(tenant_id,id)
);
CREATE INDEX enterprise_personal_search ON enterprise.personal_objects USING gin(search_text);
CREATE TABLE enterprise.holds(
 tenant_id uuid NOT NULL,id uuid NOT NULL,subject_id uuid NOT NULL,actor_id uuid NOT NULL,
 reason text NOT NULL,active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,subject_id) REFERENCES enterprise.subjects(tenant_id,id)
);
CREATE TABLE enterprise.erasure_requests(
 tenant_id uuid NOT NULL,id uuid NOT NULL,subject_id uuid NOT NULL,requestor_id uuid NOT NULL,
 status text NOT NULL DEFAULT 'requested' CHECK(status IN ('requested','completed')),
 completed_at timestamptz,PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,subject_id) REFERENCES enterprise.subjects(tenant_id,id)
);
CREATE TABLE enterprise.groups(
 tenant_id uuid NOT NULL,id uuid NOT NULL,name text NOT NULL,entra_group_id uuid,
 source_id text NOT NULL CHECK(source_id='supplier-record'),case_id uuid NOT NULL,PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id)
);
CREATE TABLE enterprise.memberships(
 tenant_id uuid NOT NULL,group_id uuid NOT NULL,actor_id uuid NOT NULL,
 expires_at timestamptz NOT NULL,revoked boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,group_id,actor_id),FOREIGN KEY(tenant_id,group_id) REFERENCES enterprise.groups(tenant_id,id),
 FOREIGN KEY(tenant_id,actor_id) REFERENCES public.users(tenant_id,id)
);
CREATE TABLE enterprise.access_requests(
 tenant_id uuid NOT NULL,id uuid NOT NULL,request_id uuid NOT NULL,subject_id uuid NOT NULL,
 source_id text NOT NULL CHECK(source_id='supplier-record'),case_id uuid NOT NULL,expires_at timestamptz NOT NULL,
 reason text NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,request_id),
 FOREIGN KEY(tenant_id,subject_id) REFERENCES public.users(tenant_id,id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES inventory.cases(tenant_id,id)
);
CREATE TABLE enterprise.access_decisions(
 tenant_id uuid NOT NULL,request_id uuid NOT NULL,approver_id uuid NOT NULL,
 decision text NOT NULL CHECK(decision IN ('approved','rejected')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,request_id),
 FOREIGN KEY(tenant_id,request_id) REFERENCES enterprise.access_requests(tenant_id,id)
);
CREATE TABLE enterprise.access_revocations(
 tenant_id uuid NOT NULL,request_id uuid NOT NULL,actor_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,request_id),
 FOREIGN KEY(tenant_id,request_id) REFERENCES enterprise.access_requests(tenant_id,id)
);
CREATE TABLE enterprise.access_reviews(
 tenant_id uuid NOT NULL,id uuid NOT NULL,subject_id uuid NOT NULL,reviewer_id uuid NOT NULL,
 snapshot_sha256 text NOT NULL,decision text NOT NULL CHECK(decision IN ('retain','revoke')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id)
);
CREATE TABLE enterprise.incidents(
 tenant_id uuid NOT NULL,id uuid NOT NULL,code text NOT NULL,
 severity text NOT NULL CHECK(severity IN ('low','medium','high')),
 status text NOT NULL DEFAULT 'investigating' CHECK(status IN ('investigating','recovered','closed')),
 revision integer NOT NULL DEFAULT 1,owner_id uuid NOT NULL,recovery_id uuid,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id)
);
CREATE TABLE enterprise.recovery_runs(
 tenant_id uuid NOT NULL,id uuid NOT NULL,kind text NOT NULL,
 passed boolean NOT NULL,manifest_sha256 text NOT NULL,receipt jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id)
);
CREATE TABLE enterprise.releases(
 tenant_id uuid NOT NULL,id uuid NOT NULL,author_id uuid NOT NULL,config jsonb NOT NULL,
 config_sha256 text NOT NULL,job_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id),
 UNIQUE(tenant_id,config_sha256),FOREIGN KEY(tenant_id,job_id) REFERENCES public.jobs(tenant_id,id)
);
CREATE TABLE enterprise.evaluations(
 tenant_id uuid NOT NULL,release_id uuid NOT NULL,report jsonb NOT NULL,
 report_sha256 text NOT NULL,passed boolean NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,release_id),
 FOREIGN KEY(tenant_id,release_id) REFERENCES enterprise.releases(tenant_id,id)
);
CREATE TABLE enterprise.release_decisions(
 tenant_id uuid NOT NULL,release_id uuid NOT NULL,approver_id uuid NOT NULL,
 config_sha256 text NOT NULL,report_sha256 text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,release_id),
 FOREIGN KEY(tenant_id,release_id) REFERENCES enterprise.releases(tenant_id,id)
);
CREATE FUNCTION enterprise.immutable_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'enterprise_history_immutable' USING ERRCODE='23514'; END $$;
DO $$ DECLARE item text; BEGIN
 FOREACH item IN ARRAY ARRAY['control_artifacts','control_history','exceptions','exception_decisions','audit',
 'access_requests','access_decisions','access_revocations','access_reviews','recovery_runs',
 'releases','evaluations','release_decisions'] LOOP
 EXECUTE format('CREATE TRIGGER immutable_%I BEFORE UPDATE OR DELETE OR TRUNCATE ON enterprise.%I FOR EACH STATEMENT EXECUTE FUNCTION enterprise.immutable_history()',item,item);
 END LOOP;
END $$;
