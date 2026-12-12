ALTER TABLE inventory.schema_version DROP CONSTRAINT IF EXISTS schema_version_version_check;
ALTER TABLE inventory.sessions ADD COLUMN IF NOT EXISTS auth_mode text NOT NULL DEFAULT 'synthetic'
 CHECK(auth_mode IN ('synthetic','entra'));
CREATE TABLE IF NOT EXISTS inventory.auth_requests (
 state_sha256 text PRIMARY KEY, nonce_sha256 text NOT NULL,
 verifier text NOT NULL, expires_at timestamptz NOT NULL
);
INSERT INTO inventory.schema_version(version) VALUES(2) ON CONFLICT DO NOTHING;
